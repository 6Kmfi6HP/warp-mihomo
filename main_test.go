package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"warp-mihomo/internal/pool"
	"warp-mihomo/internal/reload"
	"warp-mihomo/internal/warp"
)

func init() {
	_ = resolver.DefaultHosts.Insert("www.gstatic.com", resolver.HostValue{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
}
func identityForTest(t *testing.T) warp.Identity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return warp.Identity{
		PrivateKey: base64.StdEncoding.EncodeToString(private), PublicKey: base64.StdEncoding.EncodeToString(public),
		IP: "172.16.0.2", IPv6: "2606:4700:110::1",
	}
}

func rotationForTest(t *testing.T, spec pool.Spec, localExits ...bool) (*rotation, warp.Identity) {
	t.Helper()
	return rotationWithOptionsForTest(t, spec, pool.RenderOptions{}, len(localExits) > 0 && localExits[0])
}

func rotationWithOptionsForTest(t *testing.T, spec pool.Spec, opts pool.RenderOptions, localExits bool) (*rotation, warp.Identity) {
	t.Helper()
	dir := t.TempDir()
	C.SetHomeDir(dir)
	id := identityForTest(t)
	layout, err := pool.EnsureLayout(dir, spec, func(string) (warp.Identity, error) { return id, nil })
	if err != nil {
		t.Fatal(err)
	}
	raw, err := layout.RenderYAML(opts)
	if err != nil {
		t.Fatal(err)
	}
	if localExits {
		for _, exit := range layout.ExitNames() {
			entry := "  - name: " + exit + "\n    type: "
			raw = []byte(strings.Replace(string(raw), entry+"masque\n", entry+"direct\n", 1))
		}
	}
	oldInterface := dialer.DefaultInterface.Load()
	dialer.DefaultInterface.Store("warp-test-missing")
	cfg, err := config.Parse(raw)
	if err != nil {
		dialer.DefaultInterface.Store(oldInterface)
		t.Fatal(err)
	}
	runtime, err := reload.Configure(cfg, raw, layout)
	if err != nil {
		dialer.DefaultInterface.Store(oldInterface)
		t.Fatal(err)
	}
	tunnel.UpdateProxies(cfg.Proxies, cfg.Providers)
	t.Cleanup(func() {
		for _, provider := range tunnel.Providers() {
			if closer, ok := provider.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
		}
		for _, proxy := range tunnel.Proxies() {
			_ = proxy.Close()
		}
		tunnel.UpdateProxies(nil, nil)
		dialer.DefaultInterface.Store(oldInterface)
	})
	return &rotation{
		data: dir, layout: layout, inventory: layout.Clone(), runtime: runtime, nextID: layout.NextGeneration(),
		tun: opts.TUN, direct: opts.Direct, mixedPort: opts.MixedPort, upstream: opts.Upstream,
		register: func(context.Context, string) (warp.Identity, error) { return id, nil },
		probe:    func(context.Context, C.Proxy) error { return nil },
	}, id
}

func TestUpstreamSOCKS5Flags(t *testing.T) {
	t.Setenv("WARP_MIXED_PORT", "1080")
	t.Setenv("WARP_UPSTREAM_SOCKS5", "")
	if opts, err := flags("run", nil); err != nil || opts.upstream.Enabled() {
		t.Fatalf("default upstream should be disabled: %v", err)
	}
	t.Setenv("WARP_UPSTREAM_SOCKS5", "socks5h://env.example:1080")
	for _, tc := range []struct {
		args []string
		host string
	}{
		{nil, "env.example"},
		{[]string{"-upstream-socks5=socks5://flag.example:1081"}, "flag.example"},
		{[]string{"-upstream-socks5=off"}, ""},
		{[]string{"-upstream-socks5="}, ""},
	} {
		opts, err := flags("run", tc.args)
		if err != nil || opts.upstream.Server != tc.host {
			t.Errorf("%v: server = %q, want %q, error = %v", tc.args, opts.upstream.Server, tc.host, err)
		}
	}
	t.Setenv("WARP_UPSTREAM_SOCKS5", "socks5://secret-user:secret-password@localhost:1080")
	if _, err := flags("run", nil); err == nil || !strings.Contains(err.Error(), "mixed-port") || strings.Contains(err.Error(), "secret") {
		t.Errorf("expected a redacted loopback error, got %v", err)
	}
	if opts, err := flags("run", []string{"-mixed-port=0"}); err != nil || !opts.upstream.Enabled() {
		t.Errorf("disabled mixed listener should allow a loopback upstream: %v", err)
	}
	if opts, err := flags("enroll", nil); err != nil || opts.upstream.Enabled() {
		t.Errorf("enroll should ignore upstream env: %v", err)
	}
	if _, err := flags("enroll", []string{"-upstream-socks5=off"}); err == nil {
		t.Error("enroll accepted the run-only flag")
	}
}

func TestEnvFlagPrecedenceWithInvalidEnv(t *testing.T) {
	// Regression invariant: an unset or empty env var uses the default, and a
	// valid CLI flag overrides even an invalid env var without failing first.
	t.Setenv("WARP_MIXED_PORT", "not-a-port")
	opts, err := flags("run", []string{"-mixed-port=18081"})
	if err != nil {
		t.Fatalf("flag failed to override invalid env: %v", err)
	}
	if opts.mixedPort != 18081 {
		t.Fatalf("mixedPort = %d, want 18081", opts.mixedPort)
	}
	t.Setenv("WARP_MIXED_PORT", "")
	opts, err = flags("run", nil)
	if err != nil || opts.mixedPort != 1080 {
		t.Fatalf("empty WARP_MIXED_PORT = %d, err = %v", opts.mixedPort, err)
	}
}

func TestMixedPortFlags(t *testing.T) {
	t.Setenv("WARP_MIXED_PORT", "")
	opts, err := flags("run", nil)
	if err != nil {
		t.Fatal(err)
	}
	if opts.mixedPort != 1080 {
		t.Fatalf("default mixed port %d", opts.mixedPort)
	}

	t.Setenv("WARP_MIXED_PORT", "18080")
	opts, err = flags("run", nil)
	if err != nil {
		t.Fatal(err)
	}
	if opts.mixedPort != 18080 {
		t.Fatalf("env mixed port %d", opts.mixedPort)
	}

	opts, err = flags("run", []string{"-mixed-port", "0"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.mixedPort != 0 {
		t.Fatalf("flag did not override env: %d", opts.mixedPort)
	}

	t.Setenv("WARP_MIXED_PORT", "nope")
	if _, err := flags("run", nil); err == nil {
		t.Fatal("expected invalid WARP_MIXED_PORT to fail")
	}
}

func TestEnsureMixedRequiresListener(t *testing.T) {
	if err := ensureMixed(0); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ensureMixed(port); err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if err := ensureMixed(port); err == nil {
		t.Fatal("expected closed port to fail")
	}
}

func TestPersistKeepsMixedPort(t *testing.T) {
	r, _ := rotationForTest(t, pool.Spec{FrontsH2: 1, ExitsH2: 1})
	r.mixedPort = 18080
	r.persist()
	raw, err := os.ReadFile(filepath.Join(r.data, "mihomo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"mixed-port: 18080\n", "bind-address: '*'\n", "allow-lan: true\n"} {
		if !strings.Contains(string(raw), line) {
			t.Fatalf("persisted config missing %q:\n%s", line, raw)
		}
	}
}

func TestRotationKeepsUpstream(t *testing.T) {
	opts := pool.RenderOptions{Upstream: pool.UpstreamProxy{Server: "127.0.0.1", Port: 1}}
	r, _ := rotationWithOptionsForTest(t, pool.Spec{FrontsH3: 1, ExitsH3: 2}, opts, false)
	track := &trackRotation{network: pool.NetworkH3}
	upstream := tunnel.Proxies()[pool.UpstreamProxyName]
	if upstream == nil {
		t.Fatal("initial upstream is missing")
	}
	r.probe = func(_ context.Context, proxy C.Proxy) error {
		if strings.HasPrefix(proxy.Name(), "warp-front-") && proxy.ProxyInfo().DialerProxy != pool.UpstreamProxyName {
			return errors.New("staged front lost the upstream dialer")
		}
		return nil
	}
	for range 2 {
		if err := r.advance(context.Background(), track); err != nil {
			t.Fatal(err)
		}
		r.reap(time.Now(), defaultDrainTimeout)
		if tunnel.Proxies()[pool.UpstreamProxyName] != upstream {
			t.Fatal("rotation replaced the upstream")
		}
	}
	if len(track.queue) != 0 {
		t.Fatal("H3 track did not finish its rotation")
	}
	raw, err := os.ReadFile(filepath.Join(r.data, "mihomo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := r.layout.RenderYAML(opts)
	if err != nil || string(raw) != string(want) {
		t.Fatalf("persisted YAML differs from the active layout with upstream: %v", err)
	}
}

func TestH2MicroBatchSurvivesH3AndWriteFailures(t *testing.T) {
	spec := pool.Spec{FrontsH2: 1, ExitsH2: 2, FrontsH3: 2, ExitsH3: 3}
	r, id := rotationForTest(t, spec)
	h2, h3 := &trackRotation{network: pool.NetworkH2}, &trackRotation{network: pool.NetworkH3}
	oldH2 := r.layout.Targets[pool.NetworkH2]
	oldH3 := r.layout.Targets[pool.NetworkH3]
	h3Provider := tunnel.Providers()[oldH3]
	var registered []string
	r.register = func(_ context.Context, name string) (warp.Identity, error) {
		registered = append(registered, name)
		if strings.Contains(name, "h3") {
			return warp.Identity{}, errors.New("cloudflare 429")
		}
		return id, nil
	}
	if err := r.advance(context.Background(), h3); err == nil {
		t.Fatal("expected H3 registration failure")
	}
	if r.layout.Targets[pool.NetworkH3] != oldH3 || tunnel.Providers()[oldH3] != h3Provider {
		t.Fatal("H3 failure changed its live route")
	}
	before, err := os.ReadFile(filepath.Join(r.data, "devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Leave devices.json readable and force a real failure on the YAML rename.
	if err := os.Mkdir(filepath.Join(r.data, "mihomo.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	var probed []string
	r.probe = func(_ context.Context, p C.Proxy) error {
		probed = append(probed, p.Name())
		return nil
	}
	if err := r.advance(context.Background(), h2); err != nil {
		t.Fatal(err)
	}
	newH2 := r.layout.Targets[pool.NetworkH2]
	if newH2 == oldH2 || tunnel.Providers()[oldH3] != h3Provider || len(registered) != 3 || len(probed) != 3 || probed[1] != probed[2] {
		t.Fatalf("bad micro-batch: target %s, registered=%v probed=%v", newH2, registered, probed)
	}
	if r.layout.Exits[probed[1]] != newH2 || tunnel.Proxies()[oldH2] == nil {
		t.Fatal("new exit or previous front pool missing")
	}
	after, err := os.ReadFile(filepath.Join(r.data, "devices.json"))
	if err != nil || string(after) == string(before) {
		t.Fatalf("committed devices were not saved: %v", err)
	}
	r.reap(time.Now(), defaultDrainTimeout)
	if tunnel.Proxies()[oldH2] == nil {
		t.Fatal("old H2 front pool was removed while the second old exit still used it")
	}
	if len(r.layout.TrackExits(pool.NetworkH2)) != 2 || len(h2.queue) != 1 || h2.queue[0].front != "" {
		t.Fatalf("expected one exit-only step after micro-batch: %+v", h2.queue)
	}

	ledger := filepath.Join(r.data, "devices.json")
	if err := os.Rename(ledger, ledger+".last-good"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ledger, 0o700); err != nil {
		t.Fatal(err)
	}
	old := h2.queue[0].exit
	if err := r.advance(context.Background(), h2); err != nil {
		t.Fatal(err)
	}
	members := tunnel.Providers()[pool.PoolName].Proxies()
	if r.layout.Exits[old] != "" || slices.ContainsFunc(members, func(p C.Proxy) bool { return p.Name() == old }) ||
		len(r.layout.TrackExits(pool.NetworkH2)) != 2 || tunnel.Proxies()[old] == nil {
		t.Fatal("devices.json failure rolled back or removed the draining exit")
	}
}

func TestProbeAndCanaryFailureRetainOldAndReuseStagedIdentity(t *testing.T) {
	r, id := rotationForTest(t, pool.Spec{FrontsH2: 1, ExitsH2: 1})
	track := &trackRotation{network: pool.NetworkH2}
	oldGroup := r.layout.Targets[pool.NetworkH2]
	oldExit := r.layout.TrackExits(pool.NetworkH2)[0]
	before := tunnel.Providers()[pool.PoolName]
	registrations := 0
	r.register = func(_ context.Context, name string) (warp.Identity, error) {
		registrations++
		return id, nil
	}
	r.probe = func(_ context.Context, proxy C.Proxy) error { return errors.New("front unreachable") }
	if err := r.advance(context.Background(), track); err == nil || !strings.Contains(err.Error(), "front unreachable") {
		t.Fatalf("front failure = %v", err)
	}
	if len(track.staged) != 2 || registrations != 2 {
		t.Fatal("successful registration was not retained")
	}
	r.probe = func(_ context.Context, proxy C.Proxy) error {
		if proxy.Name() == track.staged[1].Name {
			return errors.New("exit unreachable")
		}
		return nil
	}
	if err := r.advance(context.Background(), track); err == nil || !strings.Contains(err.Error(), "exit unreachable") {
		t.Fatalf("exit failure = %v", err)
	}
	if tunnel.Providers()[pool.PoolName] != before {
		t.Fatal("failed first probe made the candidate visible")
	}
	calls := 0
	r.probe = func(_ context.Context, proxy C.Proxy) error {
		calls++
		if calls == 3 {
			members := tunnel.Providers()[pool.PoolName].Proxies()
			if len(members) != 2 || members[0].Name() != oldExit || members[1] != proxy {
				t.Fatalf("canary did not include both exits: %v", members)
			}
			return errors.New("failed during observation")
		}
		return nil
	}
	if err := r.advance(context.Background(), track); err == nil || !strings.Contains(err.Error(), "observation") {
		t.Fatalf("canary failure = %v", err)
	}
	if registrations != 2 || r.layout.Targets[pool.NetworkH2] != oldGroup || tunnel.Providers()[pool.PoolName] != before ||
		tunnel.Proxies()[oldExit] == nil || tunnel.Proxies()[track.staged[1].Name] != nil {
		t.Fatal("failed candidate changed the live pool or consumed another registration")
	}
}

func TestStagedProbeFailuresChangeEndpointThenCredentials(t *testing.T) {
	r, id := rotationForTest(t, pool.Spec{FrontsH3: 2, ExitsH3: 1})
	track := &trackRotation{network: pool.NetworkH3}
	var enrolled, endpoints []string
	r.register = func(_ context.Context, name string) (warp.Identity, error) {
		enrolled = append(enrolled, name)
		return id, nil
	}
	r.probe = func(_ context.Context, proxy C.Proxy) error {
		endpoints = append(endpoints, proxy.Addr())
		if len(endpoints) < 5 {
			return errors.New("blocked endpoint")
		}
		return nil
	}
	for range 4 {
		if err := r.advance(context.Background(), track); err == nil {
			t.Fatal("failed probe was accepted")
		}
	}
	if len(enrolled) != 1 || endpoints[0] != endpoints[1] || endpoints[1] == endpoints[2] {
		t.Fatalf("expected one retry, then a different endpoint with the same credentials: registrations=%v endpoints=%v", enrolled, endpoints)
	}
	if err := r.advance(context.Background(), track); err != nil {
		t.Fatal(err)
	}
	if len(enrolled) != 2 || enrolled[0] == enrolled[1] {
		t.Fatalf("repeated failures did not replace the credentials: %v", enrolled)
	}
}

func TestRegistrationRetryKeepsPartiallyEnrolledBatch(t *testing.T) {
	r, id := rotationForTest(t, pool.Spec{FrontsH2: 1, ExitsH2: 1})
	track := &trackRotation{network: pool.NetworkH2}
	var enrolled []string
	r.register = func(_ context.Context, name string) (warp.Identity, error) {
		enrolled = append(enrolled, name)
		if len(enrolled) == 2 {
			return warp.Identity{}, errors.New("cloudflare 429")
		}
		return id, nil
	}
	if err := r.advance(context.Background(), track); err == nil {
		t.Fatal("expected exit registration to fail")
	}
	if len(track.staged) != 2 || track.staged[0].PrivateKey != id.PrivateKey || track.staged[1].PrivateKey != "" {
		t.Fatal("registration failure discarded the successfully enrolled front")
	}
	if err := r.advance(context.Background(), track); err != nil {
		t.Fatal(err)
	}
	if len(enrolled) != 3 || enrolled[1] != enrolled[2] {
		t.Fatalf("retry should only register the missing exit: %v", enrolled)
	}
}

func TestExpiredExitClosesSessionsAndUnblocksTrack(t *testing.T) {
	spec := pool.Spec{FrontsH2: 1, ExitsH2: 1, FrontsH3: 1, ExitsH3: 1}
	r, _ := rotationForTest(t, spec, true)
	track := &trackRotation{network: pool.NetworkH2}
	oldExit := r.layout.TrackExits(pool.NetworkH2)[0]
	oldGroup := r.layout.Targets[pool.NetworkH2]
	oldFront := r.layout.FrontPools[oldGroup][0]
	activeExit := r.layout.TrackExits(pool.NetworkH3)[0]
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx := context.Background()
	metadata := func(network C.NetWork) *C.Metadata {
		m := &C.Metadata{NetWork: network}
		if err := m.SetRemoteAddress(l.Addr().String()); err != nil {
			t.Fatal(err)
		}
		return m
	}
	dial := func(name string) C.Conn {
		c, err := tunnel.Proxies()[name].DialContext(ctx, metadata(C.TCP))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	testInterface := dialer.DefaultInterface.Load()
	dialer.DefaultInterface.Store("")
	oldTCP, activeTCP := dial(oldExit), dial(activeExit)
	oldUDP, err := tunnel.Proxies()[oldExit].ListenPacketContext(ctx, metadata(C.UDP))
	dialer.DefaultInterface.Store(testInterface)
	if err != nil {
		t.Fatal(err)
	}
	defer oldUDP.Close()
	if err := r.advance(ctx, track); err != nil {
		t.Fatal(err)
	}
	retired := r.retiredAt[oldExit]
	if retired.IsZero() {
		t.Fatal("exit retirement time was not recorded")
	}
	timeout := drainTimeout(time.Hour)
	r.reap(retired.Add(timeout-time.Nanosecond), timeout)
	for _, name := range []string{oldExit, oldGroup, oldFront} {
		if tunnel.Proxies()[name] == nil {
			t.Fatalf("reaped %s before the timeout", name)
		}
	}
	if oldTCP.SetDeadline(time.Time{}) != nil || oldUDP.SetDeadline(time.Time{}) != nil {
		t.Fatal("closed a session inside the drain window")
	}
	if err := r.advance(ctx, track); !errors.Is(err, errDraining) {
		t.Fatalf("advance during drain = %v", err)
	}
	r.reap(retired.Add(timeout), timeout)
	if !errors.Is(oldTCP.SetDeadline(time.Time{}), net.ErrClosed) || !errors.Is(oldUDP.SetDeadline(time.Time{}), net.ErrClosed) {
		t.Fatal("expired TCP or UDP session remained open")
	}
	if err := activeTCP.SetDeadline(time.Time{}); err != nil || tunnel.Proxies()[activeExit] == nil {
		t.Fatalf("forced reap disturbed an active exit: %v", err)
	}
	for _, name := range []string{oldExit, oldGroup, oldFront} {
		if tunnel.Proxies()[name] != nil {
			t.Fatalf("expired proxy %s survived reap", name)
		}
	}
	if err := r.advance(ctx, track); err != nil {
		t.Fatalf("same track did not resume: %v", err)
	}
}

func TestMultiFrontRollsSlotsBeforeExitsAndReapsDependencies(t *testing.T) {
	r, _ := rotationForTest(t, pool.Spec{FrontsH3: 2, ExitsH3: 2})
	track := &trackRotation{network: pool.NetworkH3}
	oldGroup := r.layout.Targets[pool.NetworkH3]
	oldFronts := slices.Clone(r.layout.FrontPools[oldGroup])
	oldExits := r.layout.ExitNames()
	for i := range oldFronts {
		if err := r.advance(context.Background(), track); err != nil {
			t.Fatal(err)
		}
		group := r.layout.Targets[pool.NetworkH3]
		members := r.layout.FrontPools[group]
		if members[i] == oldFronts[i] || (i == 0 && members[1] != oldFronts[1]) || !slices.Equal(r.layout.ExitNames(), oldExits) {
			t.Fatalf("front slot %d changed another member or an exit: %v", i, members)
		}
		r.reap(time.Now(), defaultDrainTimeout)
		for _, name := range oldFronts {
			if tunnel.Proxies()[name] == nil {
				t.Fatalf("freed %s while old exits still need it", name)
			}
		}
	}
	for i, oldExit := range oldExits {
		if err := r.advance(context.Background(), track); err != nil {
			t.Fatal(err)
		}
		if r.layout.Exits[oldExit] != "" || tunnel.Proxies()[oldExit] == nil {
			t.Fatalf("exit %s did not move from active to draining", oldExit)
		}
		r.reap(time.Now(), defaultDrainTimeout)
		if tunnel.Proxies()[oldExit] != nil {
			t.Fatalf("idle exit %s survived reap", oldExit)
		}
		if i == 0 && tunnel.Proxies()[oldGroup] == nil {
			t.Fatal("front pool reaped before final old exit")
		}
	}
	if tunnel.Proxies()[oldGroup] != nil {
		t.Fatal("old front pool survived last old exit")
	}
	for _, name := range oldFronts {
		if tunnel.Proxies()[name] != nil {
			t.Fatalf("retired front %s survived reap", name)
		}
	}
	if len(track.queue) != 0 {
		t.Fatal("the track did not complete its cycle")
	}
}

func TestReapContinuesDuringAnotherTracksRegistration(t *testing.T) {
	spec := pool.Spec{FrontsH2: 1, ExitsH2: 1, FrontsH3: 2, ExitsH3: 1}
	r, _ := rotationForTest(t, spec)
	oldExit := r.layout.TrackExits(pool.NetworkH2)[0]
	if err := r.advance(context.Background(), &trackRotation{network: pool.NetworkH2}); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	r.register = func(ctx context.Context, name string) (warp.Identity, error) {
		close(started)
		<-ctx.Done()
		return warp.Identity{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- r.advance(ctx, &trackRotation{network: pool.NetworkH3}) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("H3 registration did not start")
	}
	reaped := make(chan bool, 1)
	go func() { reaped <- r.reap(time.Now(), defaultDrainTimeout) }()
	select {
	case changed := <-reaped:
		if !changed || tunnel.Proxies()[oldExit] != nil {
			t.Fatal("H2 exit did not reap while H3 registration was in flight")
		}
	case <-time.After(time.Second):
		t.Fatal("registration blocked the reaper")
	}
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel registration: %v", err)
	}
}

func TestMarkedHTTPClientHandlesOfficialAndFallback(t *testing.T) {
	id := identityForTest(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "api.cloudflareclient.com" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprintf(w, `{"success":true,"content":{"private_key":%q,"endpoint_pub_key":%q,"ipv4":%q,"ipv6":%q}}`, id.PrivateKey, id.PublicKey, id.IP, id.IPv6)
	}))
	defer srv.Close()
	mark := dialer.DefaultRoutingMark.Load()
	dialer.DefaultRoutingMark.Store(0x2023)
	defer dialer.DefaultRoutingMark.Store(mark)
	addresses := make(chan string, 4)
	client := markedRegistrationClient(func(ctx context.Context, network, address string, mark int) (net.Conn, error) {
		if mark != 0x2023 {
			return nil, fmt.Errorf("wrong mark 0x%x", mark)
		}
		addresses <- address
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	})
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	defer client.CloseIdleConnections()
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	got, err := registerOnce(context.Background(), client, "https://fallback.test/enroll", "test")
	if err != nil || got != id {
		t.Fatalf("marked registration result = %v", err)
	}
	if len(addresses) != 2 || <-addresses != "api.cloudflareclient.com:443" || <-addresses != "fallback.test:443" {
		t.Fatal("both endpoints must use the marked dial path")
	}
}

func TestRotationPacingAndBackoff(t *testing.T) {
	for interval, want := range map[time.Duration]time.Duration{
		time.Hour: 5 * time.Minute, 4 * time.Minute: 2 * time.Minute, time.Second: time.Second,
	} {
		if got := drainTimeout(interval); got != want {
			t.Fatalf("drain timeout for %s = %s, want %s", interval, got, want)
		}
	}
	if got := slotSpacing(time.Hour, 6); got != 10*time.Minute {
		t.Fatalf("pacing = %s", got)
	}
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, 30 * time.Minute} {
		if got := retryDelay(time.Hour, i+1); got != want {
			t.Fatalf("retry %d = %s, want %s", i, got, want)
		}
	}
	if got := retryDelay(20*time.Second, 4); got != 20*time.Second {
		t.Fatalf("retry cap = %s", got)
	}
	t.Setenv("WARP_ROTATE_CANARY", "0")
	if got, err := rotationCanary(); got != 0 || err != nil {
		t.Fatalf("zero canary = %s, %v", got, err)
	}
}
