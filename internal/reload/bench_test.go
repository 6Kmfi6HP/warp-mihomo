package reload

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"testing"

	"warp-mihomo/internal/pool"
)

type benchConn struct {
	C.Conn
}

func (benchConn) Close() error { return nil }

type benchProxy struct {
	stubProxy
}

func (p *benchProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return benchConn{}, nil
}

func BenchmarkSwitchPoolDialContext(b *testing.B) {
	tp := &trackedProxy{Proxy: &benchProxy{stubProxy: stubProxy{name: "exit-1", alive: true}}, exit: true}
	route := newSwitchPool(tp, []string{"exit-1"})
	ctx := context.Background()
	meta := &C.Metadata{NetWork: C.TCP}
	b.ReportAllocs()
	for b.Loop() {
		conn, err := route.DialContext(ctx, meta)
		if err != nil {
			b.Fatal(err)
		}
		_ = conn.Close()
	}
}

func BenchmarkTrackedProxyDialContextSteady(b *testing.B) {
	tp := &trackedProxy{Proxy: &benchProxy{stubProxy: stubProxy{name: "exit-1", alive: true}}, exit: true}
	ctx := context.Background()
	meta := &C.Metadata{NetWork: C.TCP}
	b.ReportAllocs()
	for b.Loop() {
		conn, err := tp.DialContext(ctx, meta)
		if err != nil {
			b.Fatal(err)
		}
		_ = conn.Close()
	}
}

func BenchmarkTrackedProxyDialContextDraining(b *testing.B) {
	ctx := context.Background()
	meta := &C.Metadata{NetWork: C.TCP}
	b.ReportAllocs()
	for b.Loop() {
		tp := &trackedProxy{Proxy: &benchProxy{stubProxy: stubProxy{name: "exit-1", alive: true}}, exit: true}
		tp.forceDrain()
		_, _ = tp.DialContext(ctx, meta)
	}
}

func BenchmarkRuntimeStage(b *testing.B) {
	C.SetHomeDir(b.TempDir())
	priv, pub := genBenchKeys(b)
	dev := func(role, network string, gen int, name, server string, port int) pool.Device {
		return pool.Device{
			Role: role, Network: network, Generation: gen, Name: name,
			PrivateKey: priv, PublicKey: pub,
			IP: "172.16.0.2", IPv6: "2606:4700:110::1",
			Server: server, Port: port,
		}
	}
	base := []pool.Device{
		dev(pool.RoleFront, pool.NetworkH3, 0, "warp-front-h3-1", "162.159.198.1", 4443),
		dev(pool.RoleFront, pool.NetworkH3, 0, "warp-front-h3-2", "162.159.198.2", 8443),
		dev(pool.RoleExit, pool.NetworkH3, 0, "warp-exit-h3-1", "162.159.198.1", 500),
		dev(pool.RoleExit, pool.NetworkH3, 0, "warp-exit-h3-2", "162.159.198.2", 1701),
		dev(pool.RoleExit, pool.NetworkH3, 0, "warp-exit-h3-3", "162.159.198.1", 4500),
		dev(pool.RoleFront, pool.NetworkH2, 0, "warp-front-h2-1", "162.159.198.10", 8095),
		dev(pool.RoleExit, pool.NetworkH2, 0, "warp-exit-h2-1", "162.159.198.11", 443),
	}
	first, err := pool.NewLayout(base)
	if err != nil {
		b.Fatal(err)
	}
	rawFirst, err := first.RenderYAML(pool.RenderOptions{TUN: true, MixedPort: 1080})
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Parse(rawFirst)
	if err != nil {
		b.Fatal(err)
	}
	r, err := Configure(cfg, rawFirst, first)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		for _, pd := range r.providers {
			closeProvider(pd)
		}
		tunnel.UpdateProxies(nil, nil)
	})
	next := first.Clone()
	next.Devices = append(next.Devices, dev(pool.RoleExit, pool.NetworkH3, 1, "warp-exit-h3-g1-1", "162.159.198.2", 8095))
	delete(next.Exits, "warp-exit-h3-1")
	next.Exits["warp-exit-h3-g1-1"] = first.Targets[pool.NetworkH3]
	next.Compact()
	rawNext, err := next.RenderYAML(pool.RenderOptions{TUN: true, MixedPort: 1080})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		s, err := r.Stage(rawNext)
		if err != nil {
			b.Fatal(err)
		}
		s.Discard()
	}
}

func BenchmarkRuntimeStageLayout(b *testing.B) {
	C.SetHomeDir(b.TempDir())
	priv, pub := genBenchKeys(b)
	dev := func(role, network string, gen int, name, server string, port int) pool.Device {
		return pool.Device{
			Role: role, Network: network, Generation: gen, Name: name,
			PrivateKey: priv, PublicKey: pub,
			IP: "172.16.0.2", IPv6: "2606:4700:110::1",
			Server: server, Port: port,
		}
	}
	base := []pool.Device{
		dev(pool.RoleFront, pool.NetworkH3, 0, "warp-front-h3-1", "162.159.198.1", 4443),
		dev(pool.RoleFront, pool.NetworkH3, 0, "warp-front-h3-2", "162.159.198.2", 8443),
		dev(pool.RoleExit, pool.NetworkH3, 0, "warp-exit-h3-1", "162.159.198.1", 500),
		dev(pool.RoleExit, pool.NetworkH3, 0, "warp-exit-h3-2", "162.159.198.2", 1701),
		dev(pool.RoleExit, pool.NetworkH3, 0, "warp-exit-h3-3", "162.159.198.1", 4500),
		dev(pool.RoleFront, pool.NetworkH2, 0, "warp-front-h2-1", "162.159.198.10", 8095),
		dev(pool.RoleExit, pool.NetworkH2, 0, "warp-exit-h2-1", "162.159.198.11", 443),
	}
	first, err := pool.NewLayout(base)
	if err != nil {
		b.Fatal(err)
	}
	rawFirst, err := first.RenderYAML(pool.RenderOptions{TUN: true, MixedPort: 1080})
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Parse(rawFirst)
	if err != nil {
		b.Fatal(err)
	}
	r, err := Configure(cfg, rawFirst, first)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		for _, pd := range r.providers {
			closeProvider(pd)
		}
		tunnel.UpdateProxies(nil, nil)
	})
	next := first.Clone()
	next.Devices = append(next.Devices, dev(pool.RoleExit, pool.NetworkH3, 1, "warp-exit-h3-g1-1", "162.159.198.2", 8095))
	delete(next.Exits, "warp-exit-h3-1")
	next.Exits["warp-exit-h3-g1-1"] = first.Targets[pool.NetworkH3]
	next.Compact()
	opts := pool.RenderOptions{TUN: true, MixedPort: 1080}
	b.ReportAllocs()
	for b.Loop() {
		s, err := r.StageLayout(next, opts)
		if err != nil {
			b.Fatal(err)
		}
		s.Discard()
	}
}

func BenchmarkRuntimeReapIdle(b *testing.B) {
	route := newSwitchPool(nil, []string{"active"})
	r := &Runtime{
		proxies:   map[string]C.Proxy{"active": &trackedProxy{Proxy: &stubProxy{name: "active"}, exit: true}},
		providers: map[string]P.ProxyProvider{},
		route:     route,
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = r.Reap(nil, false)
	}
}

func BenchmarkRuntimeReapActive(b *testing.B) {
	p := &trackedProxy{Proxy: &stubProxy{name: "active"}, exit: true}
	route := newSwitchPool(nil, []string{"active"})
	r := &Runtime{
		proxies:   map[string]C.Proxy{"active": p},
		providers: map[string]P.ProxyProvider{},
		route:     route,
	}
	names := []string{"active"}
	b.ReportAllocs()
	for b.Loop() {
		_ = r.Reap(names, false)
	}
}

func genBenchKeys(b *testing.B) (string, string) {
	b.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		b.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		b.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sec1), base64.StdEncoding.EncodeToString(spki)
}
