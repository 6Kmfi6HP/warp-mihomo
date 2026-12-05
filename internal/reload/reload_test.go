package reload

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	_ "github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/tunnel"

	"warp-mihomo/internal/pool"
)

type testProvider struct {
	P.ProxyProvider
	err    error
	closed bool
}

func (p *testProvider) Initial() error { return p.err }
func (p *testProvider) Close() error   { p.closed = true; closeProvider(p.ProxyProvider); return nil }

func TestPublishMergesProvidersAndPreservesOldPoolOnFailure(t *testing.T) {
	compatible := adapter.NewProxy(outbound.NewCompatible())
	old := &testProvider{}
	oldH2 := &testProvider{}
	oldH3 := &testProvider{}
	other := &testProvider{}
	oldExit := &stubProxy{name: "old", alive: true}
	nextExit := &stubProxy{name: "next", alive: true}
	initial, initialProvider, err := makeGroup(pool.PoolName, []string{"old"}, map[string]C.Proxy{"COMPATIBLE": compatible, "old": oldExit})
	if err != nil {
		t.Fatal(err)
	}
	old.ProxyProvider = initialProvider
	route := &switchPool{view: &routeView{group: initial, exits: []string{"old"}}}
	r := &Runtime{
		proxies:   map[string]C.Proxy{"COMPATIBLE": compatible, "old": oldExit, pool.PoolName: route},
		providers: map[string]P.ProxyProvider{pool.PoolName: old, "h2": oldH2, "h3": oldH3, "other": other},
		route:     route,
	}
	tunnel.UpdateProxies(r.proxies, r.providers)
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })
	stage := func(pd *testProvider) *Stage {
		return &Stage{
			proxies:   map[string]C.Proxy{"COMPATIBLE": compatible, "old": oldExit, "next": nextExit},
			owned:     map[string]C.Proxy{"next": nextExit},
			providers: map[string]P.ProxyProvider{"new-h2": pd},
		}
	}
	undo, err := r.Overlap(stage(&testProvider{}), []string{"old", "next"})
	if err != nil {
		t.Fatal(err)
	}
	if r.route.selected() != initial || old.closed || tunnel.Providers()[pool.PoolName].Count() != 2 {
		t.Fatal("canary did not retain the original consumer route")
	}
	undo()
	badProvider := &testProvider{err: errors.New("provider init failed")}
	bad := stage(badProvider)
	if err := r.Publish(bad, []string{"next"}, true); err == nil {
		t.Fatal("provider initialization failure was ignored")
	}
	bad.Discard()
	if !badProvider.closed || old.closed || route.selected() != initial || tunnel.Providers()[pool.PoolName] != old || tunnel.Proxies()["next"] != nil {
		t.Fatal("failed preparation changed the live provider or route")
	}
	if err := r.Publish(stage(&testProvider{}), []string{"next"}, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeProvider(r.providers[pool.PoolName]) })
	want := []string{"next"}
	if !old.closed || !slices.Equal(route.view.exits, want) {
		t.Fatalf("publish did not replace route before closing old provider: %v", route.view.exits)
	}
	for name, pd := range map[string]P.ProxyProvider{"h2": oldH2, "h3": oldH3, "other": other} {
		if tunnel.Providers()[name] != pd {
			t.Fatalf("provider %s was lost", name)
		}
	}
	if tunnel.Proxies()["old"] != oldExit {
		t.Fatal("old exit disappeared before reap")
	}
}

func TestStagingIsolatesDialerAndKeepsRoutingMark(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	makeLayout := func(gen int, front, exit string) pool.Layout {
		t.Helper()
		l, err := pool.NewLayout([]pool.Device{
			mustDev(t, pool.RoleFront, pool.NetworkH2, gen, front, "162.159.198.10", 4443),
			mustDev(t, pool.RoleExit, pool.NetworkH2, gen, exit, "162.159.198.11", 8443),
		})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	first := makeLayout(0, "old-front", "old-exit")
	raw, err := first.YAML(false, pool.DirectRules{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Configure(cfg, raw, first)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.UpdateProxies(r.proxies, r.providers)
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })
	if cfg.DNS.NameServer[0].ProxyAdapter != r.route {
		t.Fatal("DNS is not bound to live route")
	}
	oldMark := dialer.DefaultRoutingMark.Load()
	dialer.DefaultRoutingMark.Store(0x2023)
	t.Cleanup(func() { dialer.DefaultRoutingMark.Store(oldMark) })
	next := makeLayout(1, "new-front", "new-exit")
	raw, err = next.YAML(false, pool.DirectRules{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := r.Stage(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Discard()
	if s.Proxy("new-exit").ProxyInfo().DialerProxy != next.Targets[pool.NetworkH2] {
		t.Fatal("candidate is not bound to its versioned front pool")
	}
	if tunnel.Proxies()["new-exit"] != nil || tunnel.Proxies()[next.Targets[pool.NetworkH2]] != nil {
		t.Fatal("stage leaked into live map")
	}
	if dialer.DefaultRoutingMark.Load() != 0x2023 {
		t.Fatal("staging rewrote routing mark")
	}
}

type closeCountingProxy struct {
	C.Proxy
	closed int
}

func (p *closeCountingProxy) Close() error {
	p.closed++
	return p.Proxy.Close()
}

func TestRollingWithUpstream(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	first, err := pool.NewLayout([]pool.Device{
		mustDev(t, pool.RoleFront, pool.NetworkH3, 0, "old-front", "162.159.198.1", 4443),
		mustDev(t, pool.RoleExit, pool.NetworkH3, 0, "old-exit", "162.159.198.2", 8443),
	})
	if err != nil {
		t.Fatal(err)
	}
	render := func(layout pool.Layout) []byte {
		t.Helper()
		raw, err := layout.RenderYAML(pool.RenderOptions{Upstream: pool.UpstreamProxy{Server: "127.0.0.1", Port: 1}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := render(first)
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	upstream := &closeCountingProxy{Proxy: cfg.Proxies[pool.UpstreamProxyName]}
	cfg.Proxies[pool.UpstreamProxyName] = upstream
	r, err := Configure(cfg, raw, first)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, provider := range r.providers {
			closeProvider(provider)
		}
		tunnel.UpdateProxies(nil, nil)
	})
	check := func(proxy C.Proxy, dialer string, exit bool) {
		t.Helper()
		tracked, ok := proxy.(*trackedProxy)
		if !ok || tracked.exit != exit || tracked.ProxyInfo().DialerProxy != dialer {
			t.Fatalf("expected tracked proxy with dialer %s and exit=%t, got %T", dialer, exit, proxy)
		}
	}
	oldGroup := first.Targets[pool.NetworkH3]
	check(r.proxies["old-front"], pool.UpstreamProxyName, false)
	check(r.proxies["old-exit"], oldGroup, true)
	frontOnly := first.Clone()
	newGroup := pool.FrontGroupName(pool.NetworkH3, 1)
	frontOnly.Devices = append(frontOnly.Devices, mustDev(t, pool.RoleFront, pool.NetworkH3, 1, "new-front", "162.159.198.1", 500))
	frontOnly.Targets[pool.NetworkH3], frontOnly.FrontPools[newGroup] = newGroup, []string{"new-front"}
	stage := func(layout pool.Layout) *Stage {
		t.Helper()
		s, err := r.Stage(render(layout))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Discard)
		if s.Proxy(pool.UpstreamProxyName) != upstream || s.owned[pool.UpstreamProxyName] != nil {
			t.Fatal("stage did not reuse the parsed upstream")
		}
		return s
	}
	discarded := stage(frontOnly)
	check(discarded.Proxy("new-front"), pool.UpstreamProxyName, false)
	discarded.Discard()
	if upstream.closed != 0 {
		t.Fatal("discard closed the live upstream")
	}
	if err := r.Publish(stage(frontOnly), frontOnly.ExitNames(), false); err != nil {
		t.Fatal(err)
	}
	check(r.proxies["new-front"], pool.UpstreamProxyName, false)
	exitOnly := frontOnly.Clone()
	exitOnly.Devices = append(exitOnly.Devices, mustDev(t, pool.RoleExit, pool.NetworkH3, 2, "new-exit", "162.159.198.2", 1701))
	delete(exitOnly.Exits, "old-exit")
	exitOnly.Exits["new-exit"] = newGroup
	exitOnly.Compact()
	s := stage(exitOnly)
	check(s.Proxy("new-exit"), newGroup, true)
	if err := r.Publish(s, exitOnly.ExitNames(), true); err != nil {
		t.Fatal(err)
	}
	retired := []string{"old-exit", oldGroup, "old-front"}
	if dropped := r.Reap(append(slices.Clone(retired), pool.UpstreamProxyName), true); !slices.Equal(dropped, retired) {
		t.Fatalf("reaped %v, want %v", dropped, retired)
	}
	if r.proxies[pool.UpstreamProxyName] != upstream || upstream.closed != 0 {
		t.Fatal("upstream did not survive reaping")
	}
}

func TestCompileRejectsNonStringDialer(t *testing.T) {
	for _, value := range []string{"42", "null"} {
		s, err := compile([]byte("proxies:\n  - {name: bad, type: direct, dialer-proxy: "+value+"}\n"), nil)
		if err == nil {
			s.Discard()
			t.Errorf("accepted dialer-proxy: %s", value)
		} else if !strings.Contains(err.Error(), "dialer-proxy must be a string") {
			t.Errorf("unexpected validation error: %v", err)
		}
	}
}

func TestProbeRequiresExpectedStatus(t *testing.T) {
	ctx := context.Background()
	if err := ProbeNode(ctx, &stubProxy{alive: false}); err == nil {
		t.Fatal("URLTest with unexpected HTTP status was accepted")
	}
	if err := ProbeNode(ctx, &stubProxy{alive: true}); err != nil {
		t.Fatal(err)
	}
	if VerifiedAlive(adapter.NewProxy(outbound.NewCompatible())) {
		t.Fatal("optimistic initial health was treated as verified")
	}
}

func TestReapWaitsForDialsAndConnections(t *testing.T) {
	oldExit := &trackedProxy{Proxy: &stubProxy{name: "old", alive: true}}
	old := &routeView{exits: []string{"old"}}
	route := &switchPool{view: old}
	r := &Runtime{proxies: map[string]C.Proxy{"old": oldExit}, route: route}
	_, done := route.borrow()
	route.mu.Lock()
	route.replaceLocked(&routeView{})
	route.mu.Unlock()
	if got := r.Reap([]string{"old"}, false); len(got) != 0 {
		t.Fatal("reaped a borrowed route")
	}
	_, finishDial := oldExit.begin(context.Background())
	if finishDial == nil {
		t.Fatal("exit was sealed while dialing")
	}
	done()
	if got := r.Reap([]string{"old"}, false); len(got) != 0 {
		t.Fatal("reaped an exit with a live lease")
	}
	finishDial()
	oldExit.release()
	if got := r.Reap([]string{"old"}, false); !slices.Equal(got, []string{"old"}) {
		t.Fatalf("did not reap idle exit: %v", got)
	}
	if _, done := oldExit.begin(context.Background()); done != nil {
		t.Fatal("old exit accepted traffic after reap")
	}
	tunnel.UpdateProxies(nil, nil)
}

func TestForcedReapCancelsPendingDialAndRejectsLateConnection(t *testing.T) {
	proxy := &trackedProxy{Proxy: &stubProxy{name: "old"}, exit: true}
	route := &switchPool{view: &routeView{exits: []string{"old"}}}
	runtime := &Runtime{proxies: map[string]C.Proxy{"old": proxy}, route: route}
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })
	ctx, done := proxy.begin(context.Background())
	if done == nil {
		t.Fatal("dial unexpectedly rejected")
	}
	defer done()
	if got := runtime.Reap([]string{"old"}, true); len(got) != 0 || ctx.Err() != nil {
		t.Fatal("forced reap touched an active exit")
	}
	route.mu.Lock()
	route.replaceLocked(&routeView{})
	route.mu.Unlock()
	if got := runtime.Reap([]string{"old"}, true); len(got) != 0 {
		t.Fatal("removed exit before its pending dial completed")
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("pending dial was not canceled")
	}
	if proxy.track(nil) {
		t.Fatal("sealed exit accepted a late connection")
	}
	proxy.release()
	if got := runtime.Reap([]string{"old"}, true); !slices.Equal(got, []string{"old"}) {
		t.Fatalf("reap after pending dial canceled: %v", got)
	}
}

type stubProxy struct {
	C.Proxy
	name  string
	alive bool
}

func (p *stubProxy) Name() string                      { return p.name }
func (p *stubProxy) Close() error                      { return nil }
func (p *stubProxy) ProxyInfo() C.ProxyInfo            { return C.ProxyInfo{} }
func (p *stubProxy) AliveForTestUrl(string) bool       { return p.alive }
func (p *stubProxy) DelayHistory() []C.DelayHistory    { return nil }
func (p *stubProxy) LastDelayForTestUrl(string) uint16 { return 1 }
func (p *stubProxy) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	return 1, nil
}
func (p *stubProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, net.ErrClosed
}

func mustDev(t *testing.T, role, network string, gen int, name, server string, port int) pool.Device {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pool.Device{
		Role:       role,
		Network:    network,
		Name:       name,
		Generation: gen,
		PrivateKey: base64.StdEncoding.EncodeToString(sec1),
		PublicKey:  base64.StdEncoding.EncodeToString(spki),
		IP:         "172.16.0.2",
		IPv6:       "2606:4700:110::1",
		Server:     server,
		Port:       port,
	}
}
