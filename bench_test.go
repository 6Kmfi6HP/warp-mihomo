package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"warp-mihomo/internal/pool"
	"warp-mihomo/internal/reload"
	"warp-mihomo/internal/warp"
)

func newBenchRotation(b *testing.B, spec pool.Spec) *rotation {
	b.Helper()
	dir := b.TempDir()
	C.SetHomeDir(dir)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	sec1, _ := x509.MarshalECPrivateKey(key)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	id := warp.Identity{
		PrivateKey: base64.StdEncoding.EncodeToString(sec1),
		PublicKey:  base64.StdEncoding.EncodeToString(spki),
		IP:         "172.16.0.2",
		IPv6:       "2606:4700:110::1",
	}
	layout, err := pool.EnsureLayout(dir, spec, func(string) (warp.Identity, error) { return id, nil })
	if err != nil {
		b.Fatal(err)
	}
	raw, err := layout.RenderYAML(pool.RenderOptions{TUN: true, MixedPort: 1080})
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Parse(raw)
	if err != nil {
		b.Fatal(err)
	}
	rt, err := reload.Configure(cfg, raw, layout)
	if err != nil {
		b.Fatal(err)
	}
	oldInterface := dialer.DefaultInterface.Load()
	dialer.DefaultInterface.Store("warp-test-missing")
	tunnel.UpdateProxies(cfg.Proxies, cfg.Providers)
	b.Cleanup(func() {
		for _, provider := range tunnel.Providers() {
			if closer, ok := provider.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
		}
		tunnel.UpdateProxies(nil, nil)
		dialer.DefaultInterface.Store(oldInterface)
	})
	return &rotation{
		data: dir, layout: layout, inventory: layout.Clone(), runtime: rt, nextID: layout.NextGeneration(),
		tun: true, mixedPort: 1080,
		register: func(context.Context, string) (warp.Identity, error) { return id, nil },
		probe:    func(context.Context, C.Proxy) error { return nil },
	}
}

func BenchmarkRotationReapIdle(b *testing.B) {
	r := newBenchRotation(b, pool.Spec{FrontsH3: 2, ExitsH3: 3, FrontsH2: 1, ExitsH2: 1})
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		if r.reap(now, defaultDrainTimeout) {
			b.Fatal("unexpected reap")
		}
	}
}

func BenchmarkRotationReapActive(b *testing.B) {
	r := newBenchRotation(b, pool.Spec{FrontsH3: 2, ExitsH3: 3, FrontsH2: 1, ExitsH2: 1})
	// Retire one H3 exit so reap actually inspects retiring exits and dependencies.
	exit := r.layout.TrackExits(pool.NetworkH3)[0]
	delete(r.layout.Exits, exit)
	r.retiredAt = map[string]time.Time{exit: time.Now()}
	// Keep it non-droppable during the benchmark by removing it from runtime? No,
	// if runtime drops it on iteration 1, subsequent iterations are idle.
	// Use a future time window & re-add if dropped, or test with active layout mismatch.
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		r.reap(now, defaultDrainTimeout)
		if _, ok := r.inventory.Exits[exit]; !ok {
			b.StopTimer()
			r.inventory.Exits[exit] = r.layout.Targets[pool.NetworkH3]
			r.retiredAt[exit] = now
			b.StartTimer()
		}
	}
}

func BenchmarkRotationAdvance(b *testing.B) {
	r := newBenchRotation(b, pool.Spec{FrontsH3: 2, ExitsH3: 3, FrontsH2: 1, ExitsH2: 1})
	track := &trackRotation{network: pool.NetworkH3}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if err := r.advance(ctx, track); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		r.reap(time.Now().Add(time.Hour), defaultDrainTimeout)
		b.StartTimer()
	}
}
