package reload

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	_ "github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/tunnel"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"warp-mihomo/internal/pool"
)

func propKeyPair(t *testing.T) (string, string) {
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
	return base64.StdEncoding.EncodeToString(sec1), base64.StdEncoding.EncodeToString(spki)
}

func propMakeLayout(t *testing.T, priv, pub string, gen int, netw string, fOct, eOct, fPort, ePort int) pool.Layout {
	t.Helper()
	l, err := pool.NewLayout([]pool.Device{
		{
			Role: pool.RoleFront, Network: netw, Generation: gen,
			Name: fmt.Sprintf("f-%s-g%d", netw, gen), PrivateKey: priv, PublicKey: pub,
			IP: "172.16.0.2", IPv6: "2606:4700:110::1",
			Server: fmt.Sprintf("162.159.198.%d", fOct), Port: fPort,
		},
		{
			Role: pool.RoleExit, Network: netw, Generation: gen,
			Name: fmt.Sprintf("e-%s-g%d", netw, gen), PrivateKey: priv, PublicKey: pub,
			IP: "172.16.0.3", IPv6: "2606:4700:110::2",
			Server: fmt.Sprintf("162.159.198.%d", eOct), Port: ePort,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPropHotReloadPreservesRoutingMark(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	rng := mrand.New(mrand.NewPCG(0xd03fe06, 0x06e5348))
	priv, pub := propKeyPair(t)
	ports := []int{4443, 8443, 500, 1701, 4500, 8095, 443}

	oldMark := dialer.DefaultRoutingMark.Load()
	t.Cleanup(func() {
		dialer.DefaultRoutingMark.Store(oldMark)
		tunnel.UpdateProxies(nil, nil)
	})

	first := propMakeLayout(t, priv, pub, 0, pool.NetworkH2, 10, 11, 4443, 8443)
	raw0, err := first.RenderYAML(pool.RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(raw0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Configure(cfg, raw0, first)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.UpdateProxies(r.proxies, r.providers)

	const trials = 100
	prevLayout := first
	for i := 1; i <= trials; i++ {
		mark := int32(1 + rng.IntN(0x7fff))
		dialer.DefaultRoutingMark.Store(mark)

		netw := pool.NetworkH2
		fOct, eOct := 12+2*(i%100), 13+2*(i%100)
		if rng.IntN(2) == 0 {
			netw = pool.NetworkH3
			fOct, eOct = 1, 2
		}
		fPort := ports[rng.IntN(len(ports))]
		ePort := ports[(rng.IntN(len(ports)-1)+1)%len(ports)]
		if fOct == eOct && fPort == ePort {
			ePort = ports[(slices.Index(ports, fPort)+1)%len(ports)]
		}
		next := propMakeLayout(t, priv, pub, i, netw, fOct, eOct, fPort, ePort)

		var st *Stage
		if i%2 == 0 {
			raw, err := next.RenderYAML(pool.RenderOptions{})
			if err != nil {
				t.Fatalf("trial %d: RenderYAML: %v", i, err)
			}
			st, err = r.Stage(raw)
			if err != nil {
				t.Fatalf("trial %d: Stage: %v", i, err)
			}
		} else {
			st, err = r.StageLayout(next, pool.RenderOptions{})
			if err != nil {
				t.Fatalf("trial %d: StageLayout: %v", i, err)
			}
		}
		if dialer.DefaultRoutingMark.Load() != mark {
			st.Discard()
			t.Fatalf("trial %d: Stage changed DefaultRoutingMark to %d, want %d", i, dialer.DefaultRoutingMark.Load(), mark)
		}

		undo, err := r.Overlap(st, next.ExitNames())
		if err != nil {
			st.Discard()
			t.Fatalf("trial %d: Overlap: %v", i, err)
		}
		if dialer.DefaultRoutingMark.Load() != mark {
			undo()
			st.Discard()
			t.Fatalf("trial %d: Overlap changed DefaultRoutingMark", i)
		}
		undo()

		if err := r.Publish(st, next.ExitNames(), true); err != nil {
			st.Discard()
			t.Fatalf("trial %d: Publish: %v", i, err)
		}
		if dialer.DefaultRoutingMark.Load() != mark {
			t.Fatalf("trial %d: Publish changed DefaultRoutingMark", i)
		}

		var retire []string
		for _, d := range prevLayout.Devices {
			retire = append(retire, d.Name)
		}
		for _, g := range prevLayout.GroupNames() {
			retire = append(retire, g)
		}
		r.Reap(retire, true)
		if dialer.DefaultRoutingMark.Load() != mark {
			t.Fatalf("trial %d: Reap changed DefaultRoutingMark", i)
		}
		prevLayout = next
	}
}

func TestPropStagingIsolationNonStringDialerAndUpstreamSurvival(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	rng := mrand.New(mrand.NewPCG(0xe0cb0fe, 0xa11e8fd))
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })

	// 1. Non-string dialer-proxy values are always rejected by compile.
	badDialers := []string{
		"42", "0", "-1", "3.14", "true", "false", "null", "~",
		"[a, b]", "[]", "{k: v}", "{}",
	}
	for i := range 100 {
		val := badDialers[rng.IntN(len(badDialers))]
		raw := []byte(fmt.Sprintf("proxies:\n  - {name: bad-%d, type: direct, dialer-proxy: %s}\n", i, val))
		s, err := compile(raw, nil)
		if err == nil {
			s.Discard()
			t.Fatalf("trial %d: compile accepted non-string dialer-proxy %s", i, val)
		}
	}

	// 2. Staging isolation, failed Publish/Discard closes staged resources, and warp-upstream survives Reap.
	priv, pub := propKeyPair(t)
	upstream := &closeCountingProxy{Proxy: &stubProxy{name: pool.UpstreamProxyName, alive: true}}
	compatible := adapter.NewProxy(outbound.NewCompatible())
	oldProv := &testProvider{}
	oldExit := &stubProxy{name: "old-exit", alive: true}
	proxies := map[string]C.Proxy{
		"COMPATIBLE":           compatible,
		pool.UpstreamProxyName: upstream,
		"old-exit":             oldExit,
	}
	initGroup, initPD, err := parseGroup(groupMap(pool.PoolName, []string{"old-exit"}, proxies), proxies)
	if err != nil {
		t.Fatal(err)
	}
	oldProv.ProxyProvider = initPD
	route := newSwitchPool(initGroup, []string{"old-exit"})
	r := &Runtime{
		proxies:   map[string]C.Proxy{"COMPATIBLE": compatible, pool.UpstreamProxyName: upstream, "old-exit": oldExit, pool.PoolName: route},
		providers: map[string]P.ProxyProvider{pool.PoolName: oldProv},
		route:     route,
	}
	tunnel.UpdateProxies(r.proxies, r.providers)

	for i := range 100 {
		next := propMakeLayout(t, priv, pub, i+1, pool.NetworkH2, 10+(i%50), 100+(i%50), 4443, 8443)
		st, err := r.StageLayout(next, pool.RenderOptions{
			MixedPort: 7890,
			Upstream:  pool.UpstreamProxy{Server: "192.0.2.1", Port: 1080},
		})
		if err != nil {
			t.Fatalf("trial %d: StageLayout: %v", i, err)
		}
		// Must not leak into live r.proxies or tunnel.Proxies() before Publish.
		for _, d := range next.Devices {
			if r.proxies[d.Name] != nil || tunnel.Proxies()[d.Name] != nil {
				st.Discard()
				t.Fatalf("trial %d: staged device %s leaked into live proxies", i, d.Name)
			}
		}

		// Inject a failing provider and attempt Publish; live state must remain intact.
		badPD := &testProvider{err: errors.New("boom")}
		st.providers["bad-prov"] = badPD
		if err := r.Publish(st, next.ExitNames(), true); err == nil {
			st.Discard()
			t.Fatalf("trial %d: expected Publish to fail", i)
		}
		st.Discard()
		if !badPD.closed || oldProv.closed || r.route.selected() != initGroup || tunnel.Providers()[pool.PoolName] != oldProv {
			t.Fatalf("trial %d: failed Publish/Discard corrupted live state", i)
		}

		// Reaping upstream must never drop or close warp-upstream.
		if dropped := r.Reap([]string{pool.UpstreamProxyName}, true); len(dropped) != 0 {
			t.Fatalf("trial %d: Reap dropped upstream: %v", i, dropped)
		}
		if r.proxies[pool.UpstreamProxyName] != upstream || upstream.closed != 0 {
			t.Fatalf("trial %d: upstream closed or removed", i)
		}
	}
}

type propProbeStub struct {
	C.Proxy
	urlErr  error
	alive   bool
	history []C.DelayHistory
}

func (p *propProbeStub) Name() string                      { return "probe-stub" }
func (p *propProbeStub) AliveForTestUrl(string) bool       { return p.alive }
func (p *propProbeStub) DelayHistory() []C.DelayHistory    { return p.history }
func (p *propProbeStub) LastDelayForTestUrl(string) uint16 { return 1 }
func (p *propProbeStub) ExtraDelayHistories() map[string]C.ProxyState {
	return map[string]C.ProxyState{TestURL: {Alive: p.alive, History: p.history}}
}
func (p *propProbeStub) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	if p.urlErr != nil {
		return 0, p.urlErr
	}
	return 10, nil
}

func TestPropProbeAndVerifiedAliveContracts(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(0xf44db68, 0x204))
	const trials = 200
	ctx := context.Background()

	if VerifiedAlive(nil) {
		t.Fatal("VerifiedAlive(nil) = true, want false")
	}
	if err := ProbeNode(ctx, nil); err == nil {
		t.Fatal("ProbeNode(nil) = nil, want error")
	}

	for i := range trials {
		var urlErr error
		if rng.IntN(2) == 0 {
			urlErr = errors.New("status != 204")
		}
		alive := rng.IntN(2) == 0
		histLen := rng.IntN(4)
		hist := make([]C.DelayHistory, histLen)
		for j := range hist {
			if rng.IntN(3) == 0 {
				hist[j] = C.DelayHistory{Delay: 0}
			} else {
				hist[j] = C.DelayHistory{Delay: uint16(1 + rng.IntN(500))}
			}
		}

		stub := &propProbeStub{urlErr: urlErr, alive: alive, history: hist}
		probeErr := ProbeNode(ctx, stub)
		wantProbeOK := urlErr == nil && alive
		if (probeErr == nil) != wantProbeOK {
			t.Fatalf("trial %d: ProbeNode err=%v, wantOK=%v (urlErr=%v, alive=%v)", i, probeErr, wantProbeOK, urlErr, alive)
		}

		wantVerified := alive && histLen > 0 && hist[histLen-1].Delay != 0
		if got := VerifiedAlive(stub); got != wantVerified {
			t.Fatalf("trial %d: VerifiedAlive=%v, want %v (alive=%v, hist=%v)", i, got, wantVerified, alive, hist)
		}
	}
}

type propCloseCounter struct {
	closed atomic.Int32
}

func (c *propCloseCounter) Close() error {
	c.closed.Add(1)
	return nil
}

type propCloseProxy struct {
	C.Proxy
	closed atomic.Int32
}

func (p *propCloseProxy) Close() error {
	p.closed.Add(1)
	return nil
}

func TestPropBoundedDrainAndReapStateMachine(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(0xd03fe06b, 0x8177418b))
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })
	const trials = 200

	for i := range trials {
		inner := &propCloseProxy{Proxy: &stubProxy{name: "exit-1", alive: true}}
		tp := &trackedProxy{Proxy: inner, exit: true}
		route := newSwitchPool(nil, []string{"exit-1"})
		r := &Runtime{
			proxies: map[string]C.Proxy{"exit-1": tp},
			route:   route,
		}

		active := true
		reaped := false
		var views []*routeView
		type dialEntry struct {
			ctx  context.Context
			done func()
		}
		var dials []dialEntry
		var conns []*propCloseCounter

		// Random sequence of operations.
		steps := 10 + rng.IntN(20)
		for step := range steps {
			switch rng.IntN(7) {
			case 0: // acquire routeView
				if active {
					views = append(views, route.acquire())
				}
			case 1: // release routeView
				if len(views) > 0 {
					idx := rng.IntN(len(views))
					views[idx].release()
					views = append(views[:idx], views[idx+1:]...)
				}
			case 2: // begin dial
				dctx, done := tp.begin(context.Background())
				if reaped {
					if done != nil {
						t.Fatalf("trial %d step %d: reaped proxy accepted begin()", i, step)
					}
				} else if done != nil {
					dials = append(dials, dialEntry{ctx: dctx, done: done})
				}
			case 3: // finish dial
				if len(dials) > 0 {
					idx := rng.IntN(len(dials))
					dials[idx].done()
					tp.releaseConn(nil)
					dials = append(dials[:idx], dials[idx+1:]...)
				}
			case 4: // dial + track conn (mirrors dialTracked)
				if _, done := tp.begin(context.Background()); done != nil {
					done()
					c := &propCloseCounter{}
					if tp.track(c) {
						if reaped {
							t.Fatalf("trial %d step %d: reaped/sealed proxy accepted track()", i, step)
						}
						conns = append(conns, c)
					} else {
						tp.releaseConn(nil)
					}
				}
			case 5: // close conn
				if len(conns) > 0 {
					idx := rng.IntN(len(conns))
					_ = conns[idx].Close()
					tp.releaseConn(conns[idx])
					conns = append(conns[:idx], conns[idx+1:]...)
				}
			case 6: // replace route (retire exit)
				if active {
					route.replace(nil, nil)
					active = false
				}
			}

			// Periodically test Reap(false) and Reap(true) invariants.
			if rng.IntN(3) == 0 {
				force := rng.IntN(2) == 0
				dropped := r.Reap([]string{"exit-1"}, force)
				if active {
					if len(dropped) != 0 {
						t.Fatalf("trial %d step %d: Reap(force=%v) reaped active exit", i, step, force)
					}
					for _, d := range dials {
						if d.ctx.Err() != nil {
							t.Fatalf("trial %d step %d: Reap(force=%v) canceled active dial", i, step, force)
						}
					}
				} else if len(dropped) > 0 {
					reaped = true
					if inner.closed.Load() != 1 {
						t.Fatalf("trial %d step %d: reaped proxy closed %d times, want 1", i, step, inner.closed.Load())
					}
				} else if !force && (len(views) > 0 || len(dials) > 0 || len(conns) > 0) {
					// Expected: retired with active borrows/dials/conns must not be reaped under force=false.
				} else if force {
					// Under force=true on retired exit, pending dials must be canceled, open conns closed, late begin/track rejected.
					for _, d := range dials {
						if d.ctx.Err() == nil {
							t.Fatalf("trial %d step %d: force=true did not cancel pending dial", i, step)
						}
					}
					for _, c := range conns {
						if c.closed.Load() == 0 {
							t.Fatalf("trial %d step %d: force=true did not close open conn", i, step)
						}
					}
					if _, lateDone := tp.begin(context.Background()); lateDone != nil {
						t.Fatalf("trial %d step %d: sealed exit accepted late begin()", i, step)
					}
					if tp.track(&propCloseCounter{}) {
						t.Fatalf("trial %d step %d: sealed exit accepted late track()", i, step)
					}
				}
			}
		}

		// Clean up all remaining borrows/dials/conns and verify final reap closes exactly once.
		if active {
			route.replace(nil, nil)
		}
		for _, v := range views {
			v.release()
		}
		for _, d := range dials {
			d.done()
			tp.releaseConn(nil)
		}
		for _, c := range conns {
			tp.releaseConn(c)
		}
		if !reaped {
			dropped := r.Reap([]string{"exit-1"}, true)
			if !slices.Equal(dropped, []string{"exit-1"}) {
				t.Fatalf("trial %d: final Reap = %v, want [exit-1]", i, dropped)
			}
		}
		if inner.closed.Load() != 1 {
			t.Fatalf("trial %d: final inner.closed = %d, want 1", i, inner.closed.Load())
		}
	}
}

type blockingURLTestProxy struct {
	stubProxy
	started chan struct{}
	once    sync.Once
}

func (p *blockingURLTestProxy) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.once.Do(func() { close(p.started) })
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestPropOverlapStackingAndURLTestShutdownCancel(t *testing.T) {
	t.Cleanup(func() { tunnel.UpdateProxies(nil, nil) })
	compatible := adapter.NewProxy(outbound.NewCompatible())
	basePD := &testProvider{}
	e0 := &stubProxy{name: "e0", alive: true}
	e1 := &stubProxy{name: "e1", alive: true}
	e2 := &stubProxy{name: "e2", alive: true}
	proxies := map[string]C.Proxy{"COMPATIBLE": compatible, "e0": e0, "e1": e1, "e2": e2}
	initGroup, initPD, err := parseGroup(groupMap(pool.PoolName, []string{"e0"}, proxies), proxies)
	if err != nil {
		t.Fatal(err)
	}
	basePD.ProxyProvider = initPD
	route := newSwitchPool(initGroup, []string{"e0"})
	r := &Runtime{
		proxies:   map[string]C.Proxy{"COMPATIBLE": compatible, "e0": e0, "e1": e1, "e2": e2, pool.PoolName: route},
		providers: map[string]P.ProxyProvider{pool.PoolName: basePD},
		route:     route,
	}
	tunnel.UpdateProxies(r.proxies, r.providers)

	// Out-of-order Overlap + undo (FIFO: undo1 before undo2) must not close or overwrite basePD.
	st1 := &Stage{proxies: proxies}
	st2 := &Stage{proxies: proxies}
	undo1, err := r.Overlap(st1, []string{"e0", "e1"})
	if err != nil {
		t.Fatal(err)
	}
	pd1 := r.providers[pool.PoolName]
	undo2, err := r.Overlap(st2, []string{"e0", "e2"})
	if err != nil {
		t.Fatal(err)
	}
	pd2 := r.providers[pool.PoolName]
	undo1()
	undo1() // idempotent
	if r.providers[pool.PoolName] != pd2 || basePD.closed {
		t.Fatalf("FIFO undo1 corrupted active overlap or closed basePD")
	}
	undo2()
	if r.providers[pool.PoolName] != basePD || basePD.closed || r.route.observed.Load() != nil {
		t.Fatalf("undo2 did not cleanly restore basePD=%p (got %p, baseClosed=%v)", basePD, r.providers[pool.PoolName], basePD.closed)
	}
	if pd1 == nil || pd2 == nil {
		t.Fatal("missing overlap providers")
	}

	// URLTest cancels on caller ctx cancel AND on trackedProxy.Close().
	tp1 := &trackedProxy{Proxy: &blockingURLTestProxy{stubProxy: stubProxy{name: "b1"}, started: make(chan struct{})}, exit: true}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := tp1.URLTest(ctx, TestURL, utils.IntRanges[uint16]{})
		errCh <- err
	}()
	<-tp1.Proxy.(*blockingURLTestProxy).started
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("URLTest caller cancel got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("URLTest ignored caller ctx cancellation")
	}

	tp2 := &trackedProxy{Proxy: &blockingURLTestProxy{stubProxy: stubProxy{name: "b2"}, started: make(chan struct{})}, exit: true}
	errCh2 := make(chan error, 1)
	go func() {
		_, err := tp2.URLTest(context.Background(), TestURL, utils.IntRanges[uint16]{})
		errCh2 <- err
	}()
	<-tp2.Proxy.(*blockingURLTestProxy).started
	_ = tp2.Close()
	select {
	case err := <-errCh2:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("URLTest Close() cancel got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("URLTest ignored trackedProxy.Close() shutdown cancellation")
	}

	// Retired front (exit=false) with open connection must NOT be reaped on force=false, and MUST be closed & reaped on force=true.
	frontInner := &propCloseProxy{Proxy: &stubProxy{name: "old-front", alive: true}}
	tpFront := &trackedProxy{Proxy: frontInner, exit: false}
	rFront := &Runtime{proxies: map[string]C.Proxy{"old-front": tpFront}, route: newSwitchPool(nil, nil)}
	if _, done := tpFront.begin(context.Background()); done == nil {
		t.Fatal("front begin failed")
	} else {
		done()
	}
	frontConn := &propCloseCounter{}
	if !tpFront.track(frontConn) {
		t.Fatal("front track failed")
	}
	if dropped := rFront.Reap([]string{"old-front"}, false); len(dropped) != 0 {
		t.Fatalf("force=false reaped front with active conn: %v", dropped)
	}
	// force=true closes frontConn; releasing frontConn drops refcount to 0 so next/same Reap drops old-front.
	_ = rFront.Reap([]string{"old-front"}, true)
	if frontConn.closed.Load() != 1 {
		t.Fatalf("force=true did not close retired front conn")
	}
	tpFront.releaseConn(frontConn)
	if dropped := rFront.Reap([]string{"old-front"}, true); !slices.Equal(dropped, []string{"old-front"}) {
		t.Fatalf("final front Reap = %v, want [old-front]", dropped)
	}
}
