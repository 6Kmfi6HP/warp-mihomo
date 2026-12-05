// Package reload stages verified MASQUE outbounds and updates mihomo's
// proxy maps without recreating its TUN listener.
package reload

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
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

func closeProvider(p P.ProxyProvider) {
	if c, ok := p.(io.Closer); ok {
		_ = c.Close()
	}
}

type overlapEntry struct {
	pd  P.ProxyProvider
	obs C.Proxy
}
type Runtime struct {
	mu        sync.Mutex
	proxies   map[string]C.Proxy
	providers map[string]P.ProxyProvider
	route     *switchPool
	basePD    P.ProxyProvider
	overlaps  []overlapEntry
}
type frontDialer struct {
	C.Tunnel
	proxies map[string]C.Proxy
}

func (d frontDialer) Proxies() map[string]C.Proxy { return d.proxies }

type Stage struct {
	proxies, owned map[string]C.Proxy
	providers      map[string]P.ProxyProvider
}

func stageWith(base map[string]C.Proxy, fn func(*Stage) error) (s *Stage, err error) {
	s = &Stage{proxies: maps.Clone(base), providers: map[string]P.ProxyProvider{}, owned: map[string]C.Proxy{}}
	defer func() {
		if err != nil {
			s.Discard()
			s = nil
		}
	}()
	return s, fn(s)
}
func (s *Stage) Proxy(name string) C.Proxy { return s.proxies[name] }
func (s *Stage) Discard() {
	for _, p := range s.providers {
		closeProvider(p)
	}
	for _, p := range s.owned {
		_ = p.Close()
	}
	s.providers, s.owned = nil, nil
}
func (s *Stage) addProxy(m map[string]any, dialerName string, exit bool) error {
	name, _ := m["name"].(string)
	if s.proxies[name] != nil {
		return nil
	}
	dialer := frontDialer{Tunnel: tunnel.Tunnel}
	if dialerName != "" {
		if s.proxies[dialerName] == nil {
			return fmt.Errorf("%s has no dialer proxy %s", name, dialerName)
		}
		dialer.proxies = map[string]C.Proxy{dialerName: s.proxies[dialerName]}
	}
	proxy, err := adapter.ParseProxy(m, adapter.WithTunnelForAPI(dialer))
	if err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	t := &trackedProxy{Proxy: proxy, exit: exit}
	s.owned[name], s.proxies[name] = t, t
	return nil
}
func parseGroup(m map[string]any, proxies map[string]C.Proxy) (C.Proxy, P.ProxyProvider, error) {
	name, _ := m["name"].(string)
	pds := make(map[string]P.ProxyProvider, 1)
	g, err := outboundgroup.ParseProxyGroup(m, proxies, pds, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	return adapter.NewProxy(g), pds[name], nil
}
func (s *Stage) addGroup(name string, m map[string]any) error {
	if s.proxies[name] != nil {
		return nil
	}
	p, pd, err := parseGroup(m, s.proxies)
	if err == nil {
		s.proxies[name], s.owned[name], s.providers[name] = p, p, pd
	}
	return err
}
func groupMap(name string, exits []string, proxies map[string]C.Proxy) map[string]any {
	timeout := 5000
	if proxies[pool.UpstreamProxyName] != nil {
		timeout = 10000
	}
	return map[string]any{
		"name": name, "type": "load-balance", "strategy": "round-robin", "proxies": exits,
		"url": TestURL, "expected-status": "204", "interval": 60, "timeout": timeout, "lazy": false,
	}
}
func Configure(cfg *config.Config, raw []byte, layout pool.Layout) (*Runtime, error) {
	base := maps.Clone(cfg.Proxies)
	for _, n := range append(layout.GroupNames(), pool.PoolName) {
		delete(base, n)
	}
	for _, d := range layout.Devices {
		delete(base, d.Name)
	}
	s, err := compile(raw, base)
	if err != nil {
		return nil, err
	}
	p, pd, err := parseGroup(groupMap(pool.PoolName, layout.ExitNames(), s.proxies), s.proxies)
	if err != nil {
		s.Discard()
		return nil, err
	}
	route := newSwitchPool(p, layout.ExitNames())
	for name, pr := range s.owned {
		if prev := cfg.Proxies[name]; prev != nil {
			_ = prev.Close()
		}
		cfg.Proxies[name] = pr
	}
	for name, pv := range s.providers {
		closeProvider(cfg.Providers[name])
		cfg.Providers[name] = pv
	}
	closeProvider(cfg.Providers[pool.PoolName])
	cfg.Providers[pool.PoolName], cfg.Proxies[pool.PoolName] = pd, route
	for i := range cfg.DNS.NameServer {
		if cfg.DNS.NameServer[i].ProxyName == pool.PoolName {
			cfg.DNS.NameServer[i].ProxyAdapter = route
		}
	}
	for i := range cfg.DNS.NameServerPolicy {
		for j := range cfg.DNS.NameServerPolicy[i].NameServers {
			if srv := &cfg.DNS.NameServerPolicy[i].NameServers[j]; cfg.Proxies[srv.ProxyName] != nil {
				srv.ProxyAdapter = cfg.Proxies[srv.ProxyName]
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
func (r *Runtime) StageLayout(layout pool.Layout, opts pool.RenderOptions) (*Stage, error) {
	if err := opts.Upstream.ValidateNotLoopback(opts.MixedPort); err != nil {
		return nil, err
	}
	r.mu.Lock()
	base := r.proxies
	r.mu.Unlock()
	return stageWith(base, func(s *Stage) error {
		addRole := func(exit bool) error {
			for _, d := range layout.Devices {
				if (d.Role == pool.RoleExit) != exit {
					continue
				}
				dialer, net := layout.Exits[d.Name], d.Network
				if net == "" {
					net = pool.NetworkH2
				}
				if exit && dialer == "" {
					return fmt.Errorf("exit %s has no front group", d.Name)
				}
				if opts.Upstream.Enabled() && !exit {
					dialer, net = pool.UpstreamProxyName, pool.NetworkH2
				}
				m := map[string]any{
					"name": d.Name, "type": "masque", "server": d.Server, "port": d.Port,
					"private-key": d.PrivateKey, "public-key": d.PublicKey, "ip": d.IP, "ipv6": d.IPv6,
					"mtu": 1280, "udp": true, "sni": "consumer-masque.cloudflareclient.com",
					"remote-dns-resolve": true, "dns": []string{"1.1.1.1", "1.0.0.1"},
				}
				if net == pool.NetworkH3 {
					m["congestion-controller"], m["bbr-profile"] = "bbr", "standard"
				} else {
					m["network"] = "h2"
				}
				if dialer != "" {
					m["dialer-proxy"] = dialer
				}
				if err := s.addProxy(m, dialer, exit); err != nil {
					return err
				}
			}
			return nil
		}
		if err := addRole(false); err != nil {
			return err
		}
		for _, g := range layout.GroupNames() {
			if err := s.addGroup(g, groupMap(g, layout.FrontPools[g], s.proxies)); err != nil {
				return err
			}
		}
		return addRole(true)
	})
}
func compile(raw []byte, existing map[string]C.Proxy) (*Stage, error) {
	rc, err := config.UnmarshalRawConfig(raw)
	if err != nil {
		return nil, err
	}
	groups := make(map[string]bool, len(rc.ProxyGroup))
	for _, m := range rc.ProxyGroup {
		name, _ := m["name"].(string)
		groups[name] = true
	}
	return stageWith(existing, func(s *Stage) error {
		var exits []map[string]any
		for _, m := range rc.Proxy {
			if v, ok := m["dialer-proxy"]; !ok {
				err = s.addProxy(m, "", false)
			} else if d, isStr := v.(string); !isStr {
				err = fmt.Errorf("proxy %v: dialer-proxy must be a string", m["name"])
			} else if groups[d] {
				exits = append(exits, m)
			} else {
				err = s.addProxy(m, d, false)
			}
			if err != nil {
				return err
			}
		}
		for _, m := range rc.ProxyGroup {
			if name, _ := m["name"].(string); name != pool.PoolName {
				if err = s.addGroup(name, m); err != nil {
					return err
				}
			}
		}
		for _, m := range exits {
			if err = s.addProxy(m, m["dialer-proxy"].(string), true); err != nil {
				return err
			}
		}
		return nil
	})
}
func (r *Runtime) Overlap(s *Stage, exits []string) (func(), error) {
	members := make([]C.Proxy, 0, len(exits))
	for _, name := range exits {
		if s.proxies[name] == nil {
			return nil, fmt.Errorf("missing canary member %s", name)
		}
		members = append(members, s.proxies[name])
	}
	pd, err := adapterprovider.NewCompatibleProvider(pool.PoolName, members, adapterprovider.NewHealthCheck(nil, "", 0, 0, false, nil))
	if err != nil {
		return nil, err
	}
	group, err := outboundgroup.NewLoadBalance(outboundgroup.GroupCommonOption{Name: pool.PoolName, URL: TestURL, ExpectedStatus: "204"},
		outboundgroup.LoadBalanceOption{Strategy: "round-robin"}, s.proxies["COMPATIBLE"], []P.ProxyProvider{pd})
	if err == nil {
		err = pd.Initial()
	}
	if err != nil {
		closeProvider(pd)
		return nil, err
	}
	entry := overlapEntry{pd: pd, obs: adapter.NewProxy(group)}
	r.mu.Lock()
	if len(r.overlaps) == 0 {
		r.basePD = r.providers[pool.PoolName]
	}
	r.overlaps = append(r.overlaps, entry)
	next := maps.Clone(r.providers)
	next[pool.PoolName] = entry.pd
	r.providers = next
	r.route.observed.Store(&entry.obs)
	tunnel.UpdateProxies(r.proxies, next)
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if i := slices.IndexFunc(r.overlaps, func(e overlapEntry) bool { return e.pd == entry.pd }); i >= 0 {
				r.overlaps = slices.Delete(r.overlaps, i, i+1)
				next := maps.Clone(r.providers)
				if len(r.overlaps) > 0 {
					top := r.overlaps[len(r.overlaps)-1]
					next[pool.PoolName] = top.pd
					r.route.observed.Store(&top.obs)
				} else {
					next[pool.PoolName] = r.basePD
					r.basePD = nil
					r.route.observed.Store(nil)
				}
				r.providers = next
				tunnel.UpdateProxies(r.proxies, next)
			}
			r.mu.Unlock()
			closeProvider(entry.pd)
		})
	}, nil
}
func (r *Runtime) Publish(s *Stage, exits []string, replaceRoute bool) error {
	if replaceRoute {
		p, pd, err := parseGroup(groupMap(pool.PoolName, exits, s.proxies), s.proxies)
		if err != nil {
			return err
		}
		s.proxies[pool.PoolName], s.owned[pool.PoolName], s.providers[pool.PoolName] = p, p, pd
	}
	for _, pd := range s.providers {
		if err := pd.Initial(); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	proxies, providers := maps.Clone(r.proxies), maps.Clone(r.providers)
	for name, p := range s.owned {
		if name != pool.PoolName {
			proxies[name] = p
		}
	}
	maps.Copy(providers, s.providers)
	if replaceRoute {
		previous := r.providers[pool.PoolName]
		if len(r.overlaps) > 0 {
			previous = r.basePD
			r.basePD = s.providers[pool.PoolName]
			providers[pool.PoolName] = r.overlaps[len(r.overlaps)-1].pd
		}
		r.route.replace(s.proxies[pool.PoolName], exits)
		closeProvider(previous)
	}
	tunnel.UpdateProxies(proxies, providers)
	r.proxies, r.providers = proxies, providers
	s.providers, s.owned = nil, nil
	return nil
}
func (r *Runtime) Reap(names []string, force bool) []string {
	if len(names) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var dropped []string
	var proxies map[string]C.Proxy
	var providers map[string]P.ProxyProvider
	for _, name := range names {
		if name == pool.UpstreamProxyName {
			continue
		}
		if active, dialing := r.route.exitUse(name); active || (dialing && !force) {
			continue
		}
		if p, ok := r.proxies[name].(*trackedProxy); ok {
			if force {
				p.forceDrain()
			}
			if !p.seal() {
				continue
			}
		}
		if proxies == nil {
			proxies, providers = maps.Clone(r.proxies), maps.Clone(r.providers)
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
		if p := r.proxies[name]; p != nil {
			_ = p.Close()
		}
	}
	r.proxies, r.providers = proxies, providers
	return dropped
}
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
func VerifiedAlive(proxy C.Proxy) bool {
	if proxy == nil || !proxy.AliveForTestUrl(TestURL) {
		return false
	}
	h := proxy.ExtraDelayHistories()[TestURL].History
	return len(h) != 0 && h[len(h)-1].Delay != 0
}

type routeView struct {
	group C.Proxy
	exits []string
	refs  atomic.Int64
}

func (v *routeView) release() { v.refs.Add(-1) }

type switchPool struct {
	view     atomic.Pointer[routeView]
	observed atomic.Pointer[C.Proxy]
	mu       sync.Mutex
	old      []*routeView
}

func newSwitchPool(group C.Proxy, exits []string) *switchPool {
	p := &switchPool{}
	v := &routeView{group: group, exits: exits}
	v.refs.Store(1)
	p.view.Store(v)
	return p
}
func (p *switchPool) replace(group C.Proxy, exits []string) {
	next := &routeView{group: group, exits: exits}
	next.refs.Store(1)
	p.mu.Lock()
	if old := p.view.Swap(next); old != nil && old.refs.Add(-1) > 0 {
		p.old = append(p.old, old)
	}
	p.mu.Unlock()
}
func (p *switchPool) exitUse(name string) (active, dialing bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.old = slices.DeleteFunc(p.old, func(v *routeView) bool { return v.refs.Load() == 0 })
	if v := p.view.Load(); v != nil && slices.Contains(v.exits, name) {
		return true, false
	}
	return false, slices.ContainsFunc(p.old, func(v *routeView) bool { return slices.Contains(v.exits, name) })
}
func (p *switchPool) acquire() *routeView {
	for {
		v := p.view.Load()
		for c := v.refs.Load(); c > 0; c = v.refs.Load() {
			if v.refs.CompareAndSwap(c, c+1) {
				return v
			}
		}
	}
}
func (p *switchPool) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	v := p.acquire()
	c, err := v.group.DialContext(ctx, m)
	v.release()
	return c, err
}
func (p *switchPool) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	v := p.acquire()
	c, err := v.group.ListenPacketContext(ctx, m)
	v.release()
	return c, err
}
func (p *switchPool) URLTest(ctx context.Context, url string, statuses utils.IntRanges[uint16]) (uint16, error) {
	v := p.acquire()
	d, err := v.group.URLTest(ctx, url, statuses)
	v.release()
	return d, err
}
func (p *switchPool) selected() C.Proxy                { return p.view.Load().group }
func (p *switchPool) Name() string                     { return pool.PoolName }
func (p *switchPool) Adapter() C.ProxyAdapter          { return p.selected().Adapter() }
func (p *switchPool) Type() C.AdapterType              { return p.selected().Type() }
func (p *switchPool) Addr() string                     { return p.selected().Addr() }
func (p *switchPool) SupportUDP() bool                 { return p.selected().SupportUDP() }
func (p *switchPool) SupportUOT() bool                 { return p.selected().SupportUOT() }
func (p *switchPool) ProxyInfo() C.ProxyInfo           { return p.selected().ProxyInfo() }
func (p *switchPool) IsL3Protocol(m *C.Metadata) bool  { return p.selected().IsL3Protocol(m) }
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
func (p *switchPool) MarshalJSON() ([]byte, error) {
	if obs := p.observed.Load(); obs != nil {
		return (*obs).MarshalJSON()
	}
	return p.selected().MarshalJSON()
}
