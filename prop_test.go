package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"warp-mihomo/internal/pool"
	"warp-mihomo/internal/warp"
)

func TestPropPacingBackoffDrainTimeoutAndRollingSlots(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(0x8177418, 0xf44db68))
	const trials = 500

	for i := range trials {
		// Random interval from 0 up to 4 hours.
		interval := time.Duration(rng.Int64N(int64(4 * time.Hour)))
		failures := rng.IntN(25)
		slots := rng.IntN(16)

		dt := drainTimeout(interval)
		if dt < time.Second || dt > 5*time.Minute {
			t.Fatalf("trial %d: drainTimeout(%v) = %v out of [1s, 5m]", i, interval, dt)
		}
		if interval > 0 {
			want := min(5*time.Minute, max(time.Second, interval/2))
			if dt != want {
				t.Fatalf("trial %d: drainTimeout(%v) = %v, want %v", i, interval, dt, want)
			}
		}

		sp := slotSpacing(interval, slots)
		if sp < time.Nanosecond {
			t.Fatalf("trial %d: slotSpacing(%v, %d) = %v < 1ns", i, interval, slots, sp)
		}
		if sp2 := slotSpacing(interval+time.Minute, slots); sp2 < sp {
			t.Fatalf("trial %d: slotSpacing not monotonic in interval: %v -> %v", i, sp, sp2)
		}

		rd := retryDelay(interval, failures)
		maxBound := min(interval, 30*time.Minute)
		if rd > maxBound || rd < 0 {
			t.Fatalf("trial %d: retryDelay(%v, %d) = %v > %v", i, interval, failures, rd, maxBound)
		}
		if rdNext := retryDelay(interval, failures+1); rdNext < rd {
			t.Fatalf("trial %d: retryDelay not non-decreasing: %d->%v, %d->%v", i, failures, rd, failures+1, rdNext)
		}
	}

	// Rolling slot state machine across random valid layouts (1-front, multi-front, single/dual track, full & partial rotations).
	for i := range 200 {
		fh3 := rng.IntN(4)
		eh3 := 0
		if fh3 > 0 {
			eh3 = 1 + rng.IntN(max(1, 14-2*fh3-1))
		}
		fh2 := rng.IntN(4)
		eh2 := 0
		if fh2 > 0 {
			eh2 = 1 + rng.IntN(4)
		}
		if eh3+eh2 == 0 {
			fh2, eh2 = 1, 1
		}
		spec := pool.Spec{FrontsH3: fh3, ExitsH3: eh3, FrontsH2: fh2, ExitsH2: eh2}
		l, err := pool.EnsureLayout(t.TempDir(), spec, func(name string) (warp.Identity, error) {
			return warp.Identity{PrivateKey: "k-" + name, PublicKey: "p-" + name, IP: "172.16.0.2", IPv6: "2606:4700:110::" + name}, nil
		})
		if err != nil {
			t.Fatalf("trial %d: EnsureLayout(%+v): %v", i, spec, err)
		}

		for _, netw := range []string{pool.NetworkH3, pool.NetworkH2} {
			group := l.Targets[netw]
			if group == "" {
				continue
			}
			fronts := l.FrontPools[group]
			exits := l.TrackExits(netw)
			got := rotationSlots(l, netw)

			coveredFronts := map[string]bool{}
			coveredExits := map[string]bool{}
			for _, s := range got {
				if s.front != "" {
					coveredFronts[s.front] = true
				}
				if s.exit != "" {
					coveredExits[s.exit] = true
				}
			}
			for _, f := range fronts {
				if !coveredFronts[f] {
					t.Fatalf("trial %d (%s): front %s not covered in %v", i, netw, f, got)
				}
			}
			for _, e := range exits {
				if !coveredExits[e] {
					t.Fatalf("trial %d (%s): exit %s not covered in %v", i, netw, e, got)
				}
			}
			if len(fronts) == 1 && len(exits) > 0 {
				if got[0].front != fronts[0] || got[0].exit != exits[0] {
					t.Fatalf("trial %d (%s): 1-front layout must pair front+exit first, got %v", i, netw, got)
				}
			} else {
				for _, s := range got {
					if s.front != "" && s.exit != "" {
						t.Fatalf("trial %d (%s): multi-front layout must not pair front+exit, got %v", i, netw, got)
					}
				}
			}

			// Partial committed rotation: advance target group for subset of exits; rotationSlots must resume only remaining exits.
			if len(exits) >= 2 {
				lPart := l.Clone()
				newGroup := pool.FrontGroupName(netw, lPart.NextGeneration())
				lPart.Targets[netw] = newGroup
				lPart.FrontPools[newGroup] = slices.Clone(fronts)
				k := 1 + rng.IntN(len(exits)-1)
				for j := range k {
					lPart.Exits[exits[j]] = newGroup
				}
				rem := rotationSlots(lPart, netw)
				if len(rem) != len(exits)-k {
					t.Fatalf("trial %d (%s): partial rotation returned %d slots, want %d", i, netw, len(rem), len(exits)-k)
				}
				for j, s := range rem {
					if s.front != "" || s.exit != exits[k+j] {
						t.Fatalf("trial %d (%s): partial slot[%d]=%+v, want exit %s", i, netw, j, s, exits[k+j])
					}
				}
			}
		}

		// probeFailed state machine (0..20 failures, active vs canceled ctx, unknown names).
		tr := &trackRotation{
			network: pool.NetworkH2,
			staged: []pool.Device{
				{Name: "d1", Network: pool.NetworkH2, Server: "162.159.198.10", Port: 4443},
			},
		}
		ctxCanceled, cancel := context.WithCancel(context.Background())
		cancel()
		tr.probeFailed(ctxCanceled, "d1")
		if tr.probeErr != 0 || len(tr.rejected) != 0 {
			t.Fatalf("trial %d: canceled ctx mutated trackRotation", i)
		}
		tr.probeFailed(context.Background(), "unknown-device")
		if tr.probeErr != 0 {
			t.Fatalf("trial %d: unknown device mutated probeErr", i)
		}
		for f := 1; f <= 20; f++ {
			if len(tr.staged) == 0 {
				tr.staged = []pool.Device{{Name: "d1", Network: pool.NetworkH2, Server: "162.159.198.10", Port: 4443}}
			}
			tr.probeFailed(context.Background(), "d1")
			mod := f % maxProbeFailures
			if mod == 0 {
				if len(tr.staged) != 0 || tr.probeErr != 0 || tr.relocate != "" {
					t.Fatalf("trial %d f=%d: did not drop credentials at maxProbeFailures", i, f)
				}
			} else if mod >= 2 {
				if tr.relocate != "d1" {
					t.Fatalf("trial %d f=%d: relocate=%q, want d1", i, f, tr.relocate)
				}
			} else if tr.relocate != "" {
				t.Fatalf("trial %d f=%d: unexpected relocate=%q", i, f, tr.relocate)
			}
		}
	}
}

func TestPropFlagsPrecedenceMixedPortAndFallbackNormalization(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(0xaf03101, 0x06e5348))
	const trials = 200

	badEnvs := []string{"abc", "12.34", "port", "99999999999999999999999", "1080x", "true"}
	disableSpellings := []string{"", "off", "OFF", "Off", "none", "NONE", "disabled", "DISABLED", "0"}
	ws := []string{"", " ", "\t", "  "}

	for i := range trials {
		// Invalid WARP_MIXED_PORT + explicit valid -mixed-port must succeed and use the explicit flag.
		badEnv := badEnvs[rng.IntN(len(badEnvs))]
		validPort := rng.IntN(65536) // [0, 65535]
		t.Setenv("WARP_MIXED_PORT", badEnv)
		t.Setenv("WARP_UPSTREAM_SOCKS5", "")
		t.Setenv("WARP_TUN", "")
		t.Setenv("WARP_FALLBACK_REG_URL", "")

		opts, err := flags("run", []string{"-mixed-port", strconv.Itoa(validPort)})
		if err != nil {
			t.Fatalf("trial %d: explicit -mixed-port=%d failed with WARP_MIXED_PORT=%q: %v", i, validPort, badEnv, err)
		}
		if opts.mixedPort != validPort {
			t.Fatalf("trial %d: mixedPort=%d, want %d", i, opts.mixedPort, validPort)
		}

		// Out-of-range ports must always fail.
		badPort := -(1 + rng.IntN(1000))
		if rng.IntN(2) == 0 {
			badPort = 65536 + rng.IntN(100000)
		}
		if _, err := flags("run", []string{"-mixed-port", strconv.Itoa(badPort)}); err == nil {
			t.Fatalf("trial %d: out-of-range -mixed-port=%d accepted", i, badPort)
		}

		// Disable spellings of -fallback-reg-url normalize to "".
		sp := ws[rng.IntN(len(ws))] + disableSpellings[rng.IntN(len(disableSpellings))] + ws[rng.IntN(len(ws))]
		t.Setenv("WARP_MIXED_PORT", "")
		opts, err = flags("run", []string{"-fallback-reg-url", sp})
		if err != nil {
			t.Fatalf("trial %d: -fallback-reg-url=%q failed: %v", i, sp, err)
		}
		if opts.fallbackRegURL != "" {
			t.Fatalf("trial %d: normalizeFallback(%q) = %q, want empty", i, sp, opts.fallbackRegURL)
		}
	}
}

type propRoundTripper struct {
	fn func(*http.Request) (*http.Response, error)
}

func (rt propRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return rt.fn(r)
}

func TestProp429FallbackTriggerSemantics(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(0xe0cb0fe, 0xf44db68))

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
	pubPEM := "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(spki) + "\n-----END PUBLIC KEY-----\n"
	privB64 := base64.StdEncoding.EncodeToString(sec1)
	_ = privB64

	fbPayload, _ := json.Marshal(map[string]any{
		"success": true,
		"content": map[string]any{
			"private_key":      privB64,
			"endpoint_pub_key": pubPEM,
			"ipv4":             "172.16.0.2/32",
			"ipv6":             "2606:4700:110::1/128",
		},
	})
	cfPayload, _ := json.Marshal(map[string]any{
		"id":    "dev-1",
		"token": "tok-1",
		"config": map[string]any{
			"peers": []map[string]any{{"public_key": pubPEM}},
			"interface": map[string]any{
				"addresses": map[string]any{"v4": "172.16.0.2/32", "v6": "2606:4700:110::1/128"},
			},
		},
	})

	statuses := []int{200, 201, 400, 401, 403, 404, 429, 500, 502, 503}
	const trials = 200

	for i := range trials {
		status := statuses[rng.IntN(len(statuses))]
		if i < 100 {
			status = 200 + rng.IntN(400) // full 200..599 coverage
		}
		fbEnabled := rng.IntN(2) == 0
		fallbackURL := ""
		if fbEnabled {
			fallbackURL = fmt.Sprintf("https://fallback-%d.test/enroll", i)
		}

		var hosts []string
		var client *http.Client
		client = &http.Client{
			Transport: propRoundTripper{
				fn: func(req *http.Request) (*http.Response, error) {
					hosts = append(hosts, req.URL.Host)
					if req.URL.Host == "api.cloudflareclient.com" {
						if status >= 200 && status < 300 {
							return &http.Response{
								StatusCode: status,
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(bytes.NewReader(cfPayload)),
								Request:    req,
							}, nil
						}
						return &http.Response{
							StatusCode: status,
							Body:       io.NopCloser(strings.NewReader("err")),
							Request:    req,
						}, nil
					}
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(bytes.NewReader(fbPayload)),
						Request:    req,
					}, nil
				},
			},
		}

		_, regErr := registerOnce(context.Background(), client, fallbackURL, "test-node")
		wantFallback := status == http.StatusTooManyRequests && fallbackURL != ""
		gotFallback := slices.Contains(hosts, fmt.Sprintf("fallback-%d.test", i))

		if gotFallback != wantFallback {
			t.Fatalf("trial %d: status=%d fb=%q gotFallback=%v, want %v (hosts=%v, err=%v)",
				i, status, fallbackURL, gotFallback, wantFallback, hosts, regErr)
		}
		if status >= 200 && status < 300 && regErr != nil {
			t.Fatalf("trial %d: 2xx status=%d returned err=%v", i, status, regErr)
		}
		if wantFallback && regErr != nil {
			t.Fatalf("trial %d: 429 with fallback failed: %v", i, regErr)
		}
		if status == http.StatusTooManyRequests && !fbEnabled && regErr == nil {
			t.Fatalf("trial %d: 429 without fallback succeeded unexpectedly", i)
		}
	}
}

func TestPropMaxH3RelocateRetiredFrontForceDrainAndDualTrackConcurrency(t *testing.T) {
	// 1. Max H3 budget relocate: FrontsH3=1, ExitsH3=11 (2*1+11+1 = 14) must succeed on relocate.
	rMax, _ := rotationForTest(t, pool.Spec{FrontsH3: 1, ExitsH3: 11})
	trMax := &trackRotation{network: pool.NetworkH3, queue: rotationSlots(rMax.layout, pool.NetworkH3)}
	exitProbes := 0
	rMax.probe = func(_ context.Context, p C.Proxy) error {
		if strings.HasPrefix(p.Name(), "warp-exit-h3-") {
			exitProbes++
			if exitProbes <= 2 {
				return errors.New("probe failed")
			}
		}
		return nil
	}
	// Failure 1 -> probeErr=1; Failure 2 -> probeErr=2, relocate=exit; Failure 3 -> relocate runs & succeeds!
	for attempt := range 2 {
		if err := rMax.advance(context.Background(), trMax); err == nil {
			t.Fatalf("attempt %d unexpectedly succeeded", attempt)
		}
	}
	if trMax.relocate == "" {
		t.Fatal("expected relocate to be armed after 2nd probe failure at max H3 budget")
	}
	if err := rMax.advance(context.Background(), trMax); err != nil {
		t.Fatalf("advance after relocate at max H3 budget failed: %v", err)
	}

	// 2. Retired-front drain liveness: expired retired front with an active connection is force-drained.
	rDrain, _ := rotationForTest(t, pool.Spec{FrontsH2: 1, ExitsH2: 1})
	oldFront := rDrain.layout.FrontPools[rDrain.layout.Targets[pool.NetworkH2]][0]
	trDrain := &trackRotation{network: pool.NetworkH2, queue: rotationSlots(rDrain.layout, pool.NetworkH2)}
	rDrain.canary = 0
	if err := rDrain.advance(context.Background(), trDrain); err != nil {
		t.Fatalf("drain advance: %v", err)
	}
	retiredTime := rDrain.retiredAt[oldFront]
	if retiredTime.IsZero() {
		t.Fatalf("retiredAt not recorded for %s", oldFront)
	}
	if !rDrain.reap(retiredTime.Add(time.Minute), 30*time.Second) {
		t.Fatal("expired retired front+exit were not reaped after drain timeout")
	}
	if slices.ContainsFunc(rDrain.inventory.Devices, func(d pool.Device) bool { return d.Name == oldFront }) {
		t.Fatalf("retired front %s remained in inventory after forced reap", oldFront)
	}

	// 3. Concurrent H2 + H3 advance + reapLoop + persist must not clobber r.layout or devices.json.
	rDual, _ := rotationForTest(t, pool.Spec{FrontsH3: 1, ExitsH3: 2, FrontsH2: 1, ExitsH2: 2})
	rDual.canary = 5 * time.Millisecond
	rDual.regGap = 0
	trH2 := &trackRotation{network: pool.NetworkH2}
	trH3 := &trackRotation{network: pool.NetworkH3}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for range 4 {
			if err := rDual.advance(ctx, trH2); err != nil && !errors.Is(err, errDraining) {
				t.Errorf("h2 advance: %v", err)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for range 4 {
			if err := rDual.advance(ctx, trH3); err != nil && !errors.Is(err, errDraining) {
				t.Errorf("h3 advance: %v", err)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for range 12 {
			if rDual.reap(time.Now().Add(time.Hour), time.Second) {
				rDual.persist()
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
	cancel()
	rDual.reap(time.Now().Add(time.Hour), time.Second)
	rDual.persist()

	raw, err := os.ReadFile(filepath.Join(rDual.data, "devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Layout *pool.Layout `json:"layout"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.Layout == nil {
		t.Fatalf("unmarshal persisted devices.json: %v", err)
	}
	if st.Layout.Targets[pool.NetworkH2] != rDual.layout.Targets[pool.NetworkH2] ||
		st.Layout.Targets[pool.NetworkH3] != rDual.layout.Targets[pool.NetworkH3] {
		t.Fatalf("persisted targets %v != live layout targets %v", st.Layout.Targets, rDual.layout.Targets)
	}
}
