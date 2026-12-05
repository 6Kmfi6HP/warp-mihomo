package reload

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	adapterprovider "github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"

	"warp-mihomo/internal/pool"
)

const TestURL = "https://www.gstatic.com/generate_204"

// Runtime owns live map mutations. Exits resolve their dialer against an
// immutable front pool, so staging never publishes an unverified outbound.
type Runtime struct {
	mu        sync.Mutex
	proxies   map[string]C.Proxy
	providers map[string]P.ProxyProvider
	route     *switchPool
}

type frontDialer struct {
	C.Tunnel
	proxies map[string]C.Proxy
}

func (d frontDialer) Proxies() map[string]C.Proxy { return d.proxies }

type Stage struct {
	proxies   map[string]C.Proxy
	providers map[string]P.ProxyProvider
	owned     map[string]C.Proxy
}

// Discard closes only newly constructed outbounds. Publish transfers ownership.
func (s *Stage) Discard() {
	for _, provider := range s.providers {
		closeProvider(provider)
	}
	for _, proxy := range s.owned {
		_ = proxy.Close()
	}
	s.providers = nil
	s.owned = nil
}

func (s *Stage) Proxy(name string) C.Proxy { return s.proxies[name] }

// Configure prepares the initial hub config and binds DNS to the persistent
// routing object. DNS and dialer-proxy do not read mihomo's unlocked map getters.
func Configure(cfg *config.Config, raw []byte, layout pool.Layout) (*Runtime, error) {
	// Keep the parsed upstream in base so it is shared by every stage.
	base := cloneProxies(cfg.Proxies)
	for _, device := range layout.Devices {
		delete(base, device.Name)
	}
	for _, group := range layout.GroupNames() {
		delete(base, group)
	}
	delete(base, pool.PoolName)
	s, err := compile(raw, base)
	if err != nil {
		return nil, err
	}
	if err := s.group(pool.PoolName, layout.ExitNames()); err != nil {
		s.Discard()
		return nil, err
	}
	route := &switchPool{view: &routeView{group: s.proxies[pool.PoolName], exits: layout.ExitNames()}}
	for name, proxy := range s.owned {
		if prev := cfg.Proxies[name]; prev != nil {
			_ = prev.Close()
		}
		cfg.Proxies[name] = proxy
	}
	for name, provider := range s.providers {
		if prev := cfg.Providers[name]; prev != nil {
			closeProvider(prev)
		}
		cfg.Providers[name] = provider
	}
	cfg.Proxies[pool.PoolName] = route
	for i := range cfg.DNS.NameServer {
		if cfg.DNS.NameServer[i].ProxyName == pool.PoolName {
			cfg.DNS.NameServer[i].ProxyAdapter = route
		}
	}
	// The policy slices have their own backing storage.
	for i := range cfg.DNS.NameServerPolicy {
		for j := range cfg.DNS.NameServerPolicy[i].NameServers {
			server := &cfg.DNS.NameServerPolicy[i].NameServers[j]
			if proxy := cfg.Proxies[server.ProxyName]; proxy != nil {
				server.ProxyAdapter = proxy
			}
		}
	}
	return &Runtime{proxies: cfg.Proxies, providers: cfg.Providers, route: route}, nil
}

func (r *Runtime) Stage(raw []byte) (*Stage, error) {
	r.mu.Lock()
	proxies := r.proxies
	r.mu.Unlock()
	return compile(raw, proxies)
}

func compile(raw []byte, existing map[string]C.Proxy) (_ *Stage, err error) {
	rawConfig, err := config.UnmarshalRawConfig(raw)
	if err != nil {
		return nil, err
	}
	// An exit may dial a front group already present in the live map.
	groupNames := make(map[string]bool, len(rawConfig.ProxyGroup))
	for _, mapping := range rawConfig.ProxyGroup {
		name, _ := mapping["name"].(string)
		groupNames[name] = true
	}
	s := &Stage{proxies: cloneProxies(existing), providers: make(map[string]P.ProxyProvider), owned: make(map[string]C.Proxy)}
	defer func() {
		if err != nil {
			s.Discard()
		}
	}()
	addProxy := func(mapping map[string]any, dialerName string, exit bool) error {
		name, _ := mapping["name"].(string)
		if s.proxies[name] != nil {
			return nil
		}
		dialer := frontDialer{Tunnel: tunnel.Tunnel}
		if dialerName != "" {
			proxy := s.proxies[dialerName]
			if proxy == nil {
				return fmt.Errorf("%s has no dialer proxy %s", name, dialerName)
			}
			dialer.proxies = map[string]C.Proxy{dialerName: proxy}
		}
		proxy, err := adapter.ParseProxy(mapping, adapter.WithTunnelForAPI(dialer))
		if err != nil {
			return fmt.Errorf("parse %s: %w", name, err)
		}
		tracked := &trackedProxy{Proxy: proxy, exit: exit}
		s.owned[name] = tracked
		s.proxies[name] = tracked
		return nil
	}
	for _, mapping := range rawConfig.Proxy {
		if value, exists := mapping["dialer-proxy"]; !exists {
			if err := addProxy(mapping, "", false); err != nil {
				return nil, err
			}
		} else if _, ok := value.(string); !ok {
			return nil, fmt.Errorf("proxy %v: dialer-proxy must be a string", mapping["name"])
		}
	}
	for _, mapping := range rawConfig.Proxy {
		if dialerName, ok := mapping["dialer-proxy"].(string); ok && !groupNames[dialerName] {
			if err := addProxy(mapping, dialerName, false); err != nil {
				return nil, err
			}
		}
	}
	for _, mapping := range rawConfig.ProxyGroup {
		name, _ := mapping["name"].(string)
		if name == pool.PoolName || s.proxies[name] != nil {
			continue
		}
		group, err := outboundgroup.ParseProxyGroup(mapping, s.proxies, s.providers, nil, nil)
		if err != nil {
			return nil, err
		}
		proxy := adapter.NewProxy(group)
		s.proxies[name] = proxy
		s.owned[name] = proxy
	}
	for _, mapping := range rawConfig.Proxy {
		if dialerName, ok := mapping["dialer-proxy"].(string); ok && groupNames[dialerName] {
			if err := addProxy(mapping, dialerName, true); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func (s *Stage) group(name string, exits []string) error {
	group, provider, err := makeGroup(name, exits, s.proxies)
	if err != nil {
		return err
	}
	s.proxies[name] = group
	s.owned[name] = group
	s.providers[name] = provider
	return nil
}

func makeGroup(name string, exits []string, proxies map[string]C.Proxy) (C.Proxy, P.ProxyProvider, error) {
	providers := make(map[string]P.ProxyProvider)
	timeout := 5000
	if proxies[pool.UpstreamProxyName] != nil {
		timeout = 10000
	}
	group, err := outboundgroup.ParseProxyGroup(map[string]any{
		"name": name, "type": "load-balance", "strategy": "round-robin",
		"proxies": exits, "url": TestURL, "expected-status": "204",
		"interval": 60, "timeout": timeout, "lazy": false,
	}, proxies, providers, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	return adapter.NewProxy(group), providers[name], nil
}

// Overlap publishes a provider containing the candidate and all existing exits.
// Consumer traffic continues using the original route during observation.
func (r *Runtime) Overlap(s *Stage, exits []string) (func(), error) {
	members := make([]C.Proxy, 0, len(exits))
	for _, name := range exits {
		proxy := s.proxies[name]
		if proxy == nil {
			return nil, fmt.Errorf("missing canary member %s", name)
		}
		members = append(members, proxy)
	}
	check := adapterprovider.NewHealthCheck(nil, "", 0, 0, false, nil)
	provider, err := adapterprovider.NewCompatibleProvider(pool.PoolName, members, check)
	if err != nil {
		return nil, err
	}
	group, err := outboundgroup.NewLoadBalance(outboundgroup.GroupCommonOption{
		Name: pool.PoolName, URL: TestURL, ExpectedStatus: "204",
	}, outboundgroup.LoadBalanceOption{Strategy: "round-robin"}, s.proxies["COMPATIBLE"], []P.ProxyProvider{provider})
	if err != nil {
		closeProvider(provider)
		return nil, err
	}
	if err := provider.Initial(); err != nil {
		closeProvider(provider)
		return nil, err
	}
	r.mu.Lock()
	org := r.providers[pool.PoolName]
	next := maps.Clone(r.providers)
	next[pool.PoolName] = provider
	r.providers = next
	r.route.setObserved(adapter.NewProxy(group))
	tunnel.UpdateProxies(r.proxies, next)
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		next := maps.Clone(r.providers)
		next[pool.PoolName] = org
		r.providers = next
		r.route.setObserved(nil)
		tunnel.UpdateProxies(r.proxies, next)
		closeProvider(provider)
	}, nil
}

// Publish initializes providers before publishing anything. A failed
// initialization leaves the old health check and route intact.
func (r *Runtime) Publish(s *Stage, exits []string, replaceRoute bool) error {
	if replaceRoute {
		if err := s.group(pool.PoolName, exits); err != nil {
			return err
		}
	}
	for _, provider := range s.providers {
		if err := provider.Initial(); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	proxies := cloneProxies(r.proxies)
	providers := maps.Clone(r.providers)
	for name, proxy := range s.owned {
		if name != pool.PoolName {
			proxies[name] = proxy
		}
	}
	maps.Copy(providers, s.providers)
	previous := r.providers[pool.PoolName]
	tunnel.UpdateProxies(proxies, providers)
	if replaceRoute {
		r.route.mu.Lock()
		r.route.replaceLocked(&routeView{group: s.proxies[pool.PoolName], exits: exits})
		r.route.mu.Unlock()
	}
	r.proxies, r.providers = proxies, providers
	s.providers, s.owned = nil, nil
	if replaceRoute {
		closeProvider(previous)
	}
	return nil
}

// Reap removes idle retired proxies. Force is reserved for expired exits.
func (r *Runtime) Reap(names []string, force bool) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	proxies := cloneProxies(r.proxies)
	providers := maps.Clone(r.providers)
	var dropped []string
	for _, name := range names {
		if name == pool.UpstreamProxyName {
			continue
		}
		proxy := proxies[name]
		active, dialing := r.route.exitUse(name)
		if active || (dialing && !force) {
			continue
		}
		if p, ok := proxy.(*trackedProxy); ok {
			if force && p.exit {
				p.forceDrain()
			}
			if !p.seal() {
				continue
			}
		}
		delete(proxies, name)
		delete(providers, name)
		dropped = append(dropped, name)
	}
	if len(dropped) == 0 {
		return nil
	}
	tunnel.UpdateProxies(proxies, providers)
	for _, name := range dropped {
		closeProvider(r.providers[name])
		if proxy := r.proxies[name]; proxy != nil {
			_ = proxy.Close()
		}
	}
	r.proxies, r.providers = proxies, providers
	return dropped
}

// ProbeNode requires a successful HTTP 204, including mihomo's separate
// expected-status verdict. URLTest itself can return nil for another status.
func ProbeNode(ctx context.Context, proxy C.Proxy) error {
	if proxy == nil {
		return fmt.Errorf("missing staged proxy")
	}
	expected, err := utils.NewUnsignedRanges[uint16]("204")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := proxy.URLTest(ctx, TestURL, expected); err != nil {
		return err
	}
	if !proxy.AliveForTestUrl(TestURL) {
		return fmt.Errorf("%s did not return HTTP 204", proxy.Name())
	}
	return nil
}

// VerifiedAlive distinguishes completed health checks from mihomo's optimistic
// initial alive flag.
func VerifiedAlive(proxy C.Proxy) bool {
	if proxy == nil || !proxy.AliveForTestUrl(TestURL) {
		return false
	}
	history := proxy.ExtraDelayHistories()[TestURL].History
	return len(history) != 0 && history[len(history)-1].Delay != 0
}

type routeView struct {
	group C.Proxy
	exits []string
	users int
}

// switchPool is referenced by the rule engine and DNS throughout the process.
// Borrowing a view covers the gap between choosing an exit and starting its dial.
type switchPool struct {
	mu       sync.Mutex
	view     *routeView
	old      []*routeView
	observed C.Proxy
}

func (p *switchPool) replaceLocked(next *routeView) {
	if p.view.users != 0 {
		p.old = append(p.old, p.view)
	}
	p.view = next
}

func (p *switchPool) setObserved(group C.Proxy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observed = group
}

func (p *switchPool) exitUse(name string) (active, dialing bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.Contains(p.view.exits, name) {
		return true, false
	}
	for _, view := range p.old {
		if slices.Contains(view.exits, name) {
			return false, true
		}
	}
	return false, false
}

func (p *switchPool) borrow() (*routeView, func()) {
	p.mu.Lock()
	view := p.view
	view.users++
	p.mu.Unlock()
	return view, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		view.users--
		if view.users == 0 && view != p.view {
			p.old = slices.DeleteFunc(p.old, func(old *routeView) bool { return old == view })
		}
	}
}

func (p *switchPool) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	view, done := p.borrow()
	defer done()
	return view.group.DialContext(ctx, m)
}

func (p *switchPool) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	view, done := p.borrow()
	defer done()
	return view.group.ListenPacketContext(ctx, m)
}

func (p *switchPool) selected() C.Proxy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.view.group
}

func (p *switchPool) Name() string                    { return pool.PoolName }
func (p *switchPool) Adapter() C.ProxyAdapter         { return p.selected().Adapter() }
func (p *switchPool) Type() C.AdapterType             { return p.selected().Type() }
func (p *switchPool) Addr() string                    { return p.selected().Addr() }
func (p *switchPool) SupportUDP() bool                { return p.selected().SupportUDP() }
func (p *switchPool) SupportUOT() bool                { return p.selected().SupportUOT() }
func (p *switchPool) ProxyInfo() C.ProxyInfo          { return p.selected().ProxyInfo() }
func (p *switchPool) IsL3Protocol(m *C.Metadata) bool { return p.selected().IsL3Protocol(m) }

// The underlying exit may change before the dial. Hide it from rule matching.
func (p *switchPool) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
func (p *switchPool) Close() error                     { return p.selected().Close() }
func (p *switchPool) AliveForTestUrl(url string) bool  { return p.selected().AliveForTestUrl(url) }
func (p *switchPool) DelayHistory() []C.DelayHistory   { return p.selected().DelayHistory() }
func (p *switchPool) ExtraDelayHistories() map[string]C.ProxyState {
	return p.selected().ExtraDelayHistories()
}
func (p *switchPool) LastDelayForTestUrl(url string) uint16 {
	return p.selected().LastDelayForTestUrl(url)
}
func (p *switchPool) URLTest(ctx context.Context, url string, statuses utils.IntRanges[uint16]) (uint16, error) {
	view, done := p.borrow()
	defer done()
	return view.group.URLTest(ctx, url, statuses)
}
func (p *switchPool) MarshalJSON() ([]byte, error) {
	p.mu.Lock()
	group := p.observed
	if group == nil {
		group = p.view.group
	}
	p.mu.Unlock()
	return group.MarshalJSON()
}
