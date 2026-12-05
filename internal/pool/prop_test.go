package pool

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/config"
	_ "github.com/metacubex/mihomo/hub/executor"
	"go.yaml.in/yaml/v3"

	"warp-mihomo/internal/warp"
)

func propLastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	if p.Addr().Is4() {
		a := p.Addr().As4()
		hostBits := 32 - p.Bits()
		v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		if hostBits > 0 {
			v |= (uint32(1) << hostBits) - 1
		}
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	a := p.Addr().As16()
	hostBits := 128 - p.Bits()
	for i := 15; i >= 0 && hostBits > 0; i-- {
		take := min(hostBits, 8)
		a[i] |= byte((1 << take) - 1)
		hostBits -= take
	}
	return netip.AddrFrom16(a)
}

func TestPropLocalCIDRsAndRuleOrdering(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xd03fe06, 0x06e5348))

	prefixes := make([]netip.Prefix, len(localCIDRs))
	for i, s := range localCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatalf("parse localCIDR %q: %v", s, err)
		}
		if p != p.Masked() {
			t.Fatalf("localCIDR %q is not canonical", s)
		}
		last := propLastAddr(p)
		if !last.Next().IsValid() {
			t.Fatalf("localCIDR %q reaches max address %v", s, last)
		}
		if i > 0 {
			prev := prefixes[i-1]
			if prev.Addr().Is4() != p.Addr().Is4() {
				if !prev.Addr().Is4() {
					t.Fatalf("IPv6 %v precedes IPv4 %v", prev, p)
				}
			} else {
				prevLast := propLastAddr(prev)
				if !prevLast.Next().Less(p.Addr()) {
					t.Fatalf("localCIDRs[%d]=%v and [%d]=%v are overlapping or adjacent", i-1, prev, i, p)
				}
			}
		}
		prefixes[i] = p
	}

	contains := func(a netip.Addr) bool {
		for _, p := range prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}

	const trials = 500
	for i := range trials {
		var addr netip.Addr
		switch rng.IntN(12) {
		case 0: // 0.0.0.0/8 ("this" network)
			addr = netip.AddrFrom4([4]byte{0, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 1: // 10.0.0.0/8 (RFC1918)
			addr = netip.AddrFrom4([4]byte{10, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 2: // 100.64.0.0/10 (CGNAT)
			addr = netip.AddrFrom4([4]byte{100, byte(64 + rng.IntN(64)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 3: // 127.0.0.0/8 (loopback)
			addr = netip.AddrFrom4([4]byte{127, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 4: // 169.254.0.0/16 (link-local)
			addr = netip.AddrFrom4([4]byte{169, 254, byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 5: // 172.16.0.0/12 (RFC1918)
			addr = netip.AddrFrom4([4]byte{172, byte(16 + rng.IntN(16)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 6: // 192.168.0.0/16 (RFC1918)
			addr = netip.AddrFrom4([4]byte{192, 168, byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 7: // 198.18.0.0/15 (TUN / benchmark)
			addr = netip.AddrFrom4([4]byte{198, byte(18 + rng.IntN(2)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 8: // 224.0.0.0/4 (multicast)
			addr = netip.AddrFrom4([4]byte{byte(224 + rng.IntN(16)), byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		case 9: // ::/127 (unspecified + ::1)
			addr = netip.AddrFrom16([16]byte{15: byte(rng.IntN(2))})
		case 10: // fc00::/7 (ULA)
			var b [16]byte
			b[0] = byte(0xfc | rng.IntN(2))
			for j := 1; j < 16; j++ {
				b[j] = byte(rng.IntN(256))
			}
			addr = netip.AddrFrom16(b)
		case 11: // fe80::/10 (IPv6 link-local)
			var b [16]byte
			b[0] = 0xfe
			b[1] = byte(0x80 | rng.IntN(64))
			for j := 2; j < 16; j++ {
				b[j] = byte(rng.IntN(256))
			}
			addr = netip.AddrFrom16(b)
		}
		if !contains(addr) {
			t.Fatalf("trial %d: local addr %v not covered by localCIDRs", i, addr)
		}
	}

	// Verify rendered YAML puts every local CIDR rule before MATCH,warp-pool.
	dir := t.TempDir()
	l, err := EnsureLayout(dir, Spec{FrontsH3: 1, ExitsH3: 1}, propReg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tun := range []bool{false, true} {
		raw, err := l.RenderYAML(RenderOptions{TUN: tun, MixedPort: 7890})
		if err != nil {
			t.Fatalf("RenderYAML(tun=%v): %v", tun, err)
		}
		var doc struct {
			Rules []string `yaml:"rules"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal yaml: %v", err)
		}
		matchIdx := slices.Index(doc.Rules, "MATCH,"+PoolName)
		if matchIdx < 0 {
			t.Fatalf("missing MATCH,%s in rules: %v", PoolName, doc.Rules)
		}
		for _, c := range localCIDRs {
			kind := "IP-CIDR,"
			if strings.ContainsRune(c, ':') {
				kind = "IP-CIDR6,"
			}
			want := kind + c + ",DIRECT,no-resolve"
			idx := slices.Index(doc.Rules, want)
			if idx < 0 || idx >= matchIdx {
				t.Fatalf("tun=%v: rule %q idx=%d must precede MATCH idx=%d", tun, want, idx, matchIdx)
			}
		}
	}
}

func propReg(name string) (warp.Identity, error) {
	return warp.Identity{
		PrivateKey: "priv-" + name,
		PublicKey:  "pub-" + name,
		IP:         "172.16.0.2",
		IPv6:       "2606:4700:110::" + name,
	}, nil
}

func propValidSpecs(rng *rand.Rand) Spec {
	for {
		fh3 := rng.IntN(7)
		eh3 := 0
		if fh3 > 0 {
			eh3 = 1 + rng.IntN(max(1, 14-2*fh3-1))
		}
		fh2 := rng.IntN(5)
		eh2 := 0
		if fh2 > 0 {
			eh2 = 1 + rng.IntN(6)
		}
		s := Spec{FrontsH3: fh3, ExitsH3: eh3, FrontsH2: fh2, ExitsH2: eh2}
		if s.validate() == nil {
			return s
		}
	}
}

func TestPropEndpointUniquenessBalanceAndZeroWaste(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xf345dae, 0x8177418))
	const trials = 200

	for i := range trials {
		spec := propValidSpecs(rng)
		dir := t.TempDir()
		devs, err := Ensure(dir, spec, propReg)
		if err != nil {
			t.Fatalf("trial %d: Ensure(%+v) failed: %v", i, spec, err)
		}

		seenEP := map[string]bool{}
		seenH2Oct := map[int]bool{}
		portCounts := map[int]int{}
		for _, d := range devs {
			ep := net.JoinHostPort(d.Server, strconv.Itoa(d.Port))
			if seenEP[ep] {
				t.Fatalf("trial %d: duplicate endpoint %s", i, ep)
			}
			seenEP[ep] = true
			host, ok := strings.CutPrefix(d.Server, "162.159.198.")
			if !ok {
				t.Fatalf("trial %d: unexpected server %q", i, d.Server)
			}
			oct, err := strconv.Atoi(host)
			if err != nil {
				t.Fatalf("trial %d: bad server octet %q", i, d.Server)
			}
			if deviceNetwork(d) == NetworkH3 {
				if oct < 1 || oct > 2 {
					t.Fatalf("trial %d: H3 device %s has octet %d, want 1 or 2", i, d.Name, oct)
				}
			} else {
				if oct < 3 || oct > 254 {
					t.Fatalf("trial %d: H2 device %s has octet %d, want 3..254", i, d.Name, oct)
				}
				if seenH2Oct[oct] {
					t.Fatalf("trial %d: duplicate H2 octet %d", i, oct)
				}
				seenH2Oct[oct] = true
			}
			portCounts[d.Port]++
		}

		// Port balance across generation when starting from empty pool.
		minC, maxC := len(devs)+1, 0
		for _, p := range masquePorts {
			c := portCounts[p]
			if c < minC {
				minC = c
			}
			if c > maxC {
				maxC = c
			}
		}
		if spec.FrontsH3+spec.ExitsH3 <= len(masquePorts) && maxC-minC > 1 {
			t.Fatalf("trial %d: unbalanced unconstrained ports min=%d max=%d counts=%v", i, minC, maxC, portCounts)
		}

		// ReserveSlot also yields unique endpoints and respects H3/H2 rules.
		netChoice := NetworkH2
		if spec.FrontsH3 > 0 && (spec.FrontsH2 == 0 || rng.IntN(2) == 0) {
			netChoice = NetworkH3
		}
		nExtra := 1 + rng.IntN(3)
		roles := make([]string, nExtra)
		for j := range roles {
			if j%2 == 0 {
				roles[j] = RoleFront
			} else {
				roles[j] = RoleExit
			}
		}
		// Only expect ReserveSlot to succeed if capacity allows.
		h3Count := 0
		for _, d := range devs {
			if deviceNetwork(d) == NetworkH3 {
				h3Count++
			}
		}
		if netChoice == NetworkH3 && h3Count+nExtra > 2*len(masquePorts) {
			// Exhaustion: ReserveSlot must fail and Ensure with exhausted pool must make 0 reg calls.
			if _, err := ReserveSlot(devs, NetworkH3, 2, roles); err == nil {
				t.Fatalf("trial %d: expected ReserveSlot H3 exhaustion", i)
			}
			continue
		}
		res, err := ReserveSlot(devs, netChoice, 2, roles)
		if err != nil {
			t.Fatalf("trial %d: ReserveSlot(%s, %d) failed: %v", i, netChoice, nExtra, err)
		}
		for _, d := range res {
			ep := net.JoinHostPort(d.Server, strconv.Itoa(d.Port))
			if seenEP[ep] {
				t.Fatalf("trial %d: ReserveSlot produced duplicate endpoint %s", i, ep)
			}
			seenEP[ep] = true
		}
	}

	// High-occupancy pickH2Octet test (240..251 out of 252 octets used).
	for occ := 240; occ <= 252; occ++ {
		used := make(map[int]bool, occ)
		perm := rng.Perm(252)
		for j := range occ {
			used[3+perm[j]] = true
		}
		oct, err := pickH2Octet(used)
		if occ == 252 {
			if err == nil {
				t.Fatalf("expected error at 252/252 occupancy, got %d", oct)
			}
		} else {
			if err != nil {
				t.Fatalf("pickH2Octet failed at %d/252 occupancy: %v", occ, err)
			}
			if oct < 3 || oct > 254 {
				t.Fatalf("picked out-of-range octet %d", oct)
			}
		}
	}

	// Zero wasted registrations when endpoint allocation fails (exhausted H3).
	var fullH3 []Device
	idx := 0
	for _, oct := range []int{1, 2} {
		for _, port := range masquePorts {
			idx++
			fullH3 = append(fullH3, Device{
				Role: RoleExit, Network: NetworkH3, Name: fmt.Sprintf("warp-exit-h3-%d", idx),
				PrivateKey: "k", PublicKey: "p", IP: "172.16.0.2", IPv6: "2606:4700:110::1",
				Server: fmt.Sprintf("162.159.198.%d", oct), Port: port, Generation: 1,
			})
		}
	}
	ep, err := newEndpointPool(fullH3, 2)
	if err != nil {
		t.Fatal(err)
	}
	regCalls := 0
	_, err = allocDevices(&ep, fullH3, NetworkH3, 2, []string{RoleFront, RoleExit}, func(name string) (warp.Identity, error) {
		regCalls++
		return propReg(name)
	})
	if err == nil {
		t.Fatal("expected allocDevices to fail on exhausted H3 pool")
	}
	if regCalls != 0 {
		t.Fatalf("wasted %d registrations on endpoint exhaustion", regCalls)
	}
}

func TestPropSpecValidationAndDualTrackIsolation(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xd5985f7, 0xe0cb0fe))
	const trials = 500
	vals := []int{-10, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 17, 100}

	for i := range trials {
		s := Spec{
			FrontsH3: vals[rng.IntN(len(vals))],
			ExitsH3:  vals[rng.IntN(len(vals))],
			FrontsH2: vals[rng.IntN(len(vals))],
			ExitsH2:  vals[rng.IntN(len(vals))],
		}
		if i < 200 {
			// Also sample uniform range [-2, 18]
			s = Spec{
				FrontsH3: rng.IntN(21) - 2,
				ExitsH3:  rng.IntN(21) - 2,
				FrontsH2: rng.IntN(21) - 2,
				ExitsH2:  rng.IntN(21) - 2,
			}
		}
		wantOK := s.FrontsH3 >= 0 && s.FrontsH3 <= 16 &&
			s.ExitsH3 >= 0 && s.ExitsH3 <= 16 &&
			s.FrontsH2 >= 0 && s.FrontsH2 <= 16 &&
			s.ExitsH2 >= 0 && s.ExitsH2 <= 16 &&
			((s.FrontsH3 == 0) == (s.ExitsH3 == 0)) &&
			((s.FrontsH2 == 0) == (s.ExitsH2 == 0)) &&
			(s.ExitsH3+s.ExitsH2 > 0) &&
			(2*s.FrontsH3+s.ExitsH3+1 <= 14)

		gotOK := s.validate() == nil
		if gotOK != wantOK {
			t.Fatalf("trial %d: Spec%+v validate()=%v, want %v", i, s, gotOK, wantOK)
		}
	}

	// Dual-track isolation in rendered YAML across 50 random valid dual-track layouts.
	for i := range 50 {
		fh3 := 1 + rng.IntN(3)
		eh3 := 1 + rng.IntN(max(1, 14-2*fh3-1))
		fh2 := 1 + rng.IntN(3)
		eh2 := 1 + rng.IntN(4)
		s := Spec{FrontsH3: fh3, ExitsH3: eh3, FrontsH2: fh2, ExitsH2: eh2}
		if s.validate() != nil {
			continue
		}
		l, err := EnsureLayout(t.TempDir(), s, propReg)
		if err != nil {
			t.Fatalf("trial %d: EnsureLayout: %v", i, err)
		}
		raw, err := l.RenderYAML(RenderOptions{MixedPort: 7890})
		if err != nil {
			t.Fatalf("trial %d: RenderYAML: %v", i, err)
		}
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
			Groups  []struct {
				Name    string   `yaml:"name"`
				Type    string   `yaml:"type"`
				Lazy    *bool    `yaml:"lazy"`
				Proxies []string `yaml:"proxies"`
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("trial %d: yaml unmarshal: %v", i, err)
		}

		devByName := make(map[string]Device, len(l.Devices))
		for _, d := range l.Devices {
			devByName[d.Name] = d
		}
		h3Pool := l.Targets[NetworkH3]
		h2Pool := l.Targets[NetworkH2]
		h3Members := map[string]bool{}
		h2Members := map[string]bool{}

		for _, g := range doc.Groups {
			if g.Lazy == nil || *g.Lazy {
				t.Fatalf("trial %d: group %s lazy=%v, want false", i, g.Name, g.Lazy)
			}
			switch g.Name {
			case h3Pool:
				for _, m := range g.Proxies {
					h3Members[m] = true
					if devByName[m].Role != RoleFront || deviceNetwork(devByName[m]) != NetworkH3 {
						t.Fatalf("trial %d: H3 front pool contains invalid member %s", i, m)
					}
				}
			case h2Pool:
				for _, m := range g.Proxies {
					h2Members[m] = true
					if devByName[m].Role != RoleFront || deviceNetwork(devByName[m]) != NetworkH2 {
						t.Fatalf("trial %d: H2 front pool contains invalid member %s", i, m)
					}
				}
			case PoolName:
				for _, m := range g.Proxies {
					if devByName[m].Role != RoleExit {
						t.Fatalf("trial %d: %s contains non-exit %s", i, PoolName, m)
					}
				}
			}
		}
		for m := range h3Members {
			if h2Members[m] {
				t.Fatalf("trial %d: front %s in both H3 and H2 pools", i, m)
			}
		}
		for _, p := range doc.Proxies {
			name, _ := p["name"].(string)
			d := devByName[name]
			dp, _ := p["dialer-proxy"].(string)
			if d.Role == RoleExit {
				wantPool := h3Pool
				if deviceNetwork(d) == NetworkH2 {
					wantPool = h2Pool
				}
				if dp != wantPool {
					t.Fatalf("trial %d: exit %s dials %q, want %q", i, name, dp, wantPool)
				}
			} else if dp != "" {
				t.Fatalf("trial %d: front %s unexpectedly has dialer-proxy %q", i, name, dp)
			}
		}
	}
}

func TestPropRestartDropsDrainingAndPreservesLayout(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xd03fe06a, 0xf44db68))
	const trials = 100

	for i := range trials {
		spec := propValidSpecs(rng)
		dir := t.TempDir()
		l, err := EnsureLayout(dir, spec, propReg)
		if err != nil {
			t.Fatalf("trial %d: initial EnsureLayout: %v", i, err)
		}

		// Create 1..4 extra draining devices.
		nDrain := 1 + rng.IntN(4)
		draining := make([]Device, 0, nDrain)
		for j := range nDrain {
			draining = append(draining, Device{
				Role:       RoleExit,
				Network:    NetworkH2,
				Name:       fmt.Sprintf("warp-drain-%d-%d", i, j),
				PrivateKey: "priv-drain",
				PublicKey:  "pub-drain",
				IP:         "172.16.0.99",
				IPv6:       "2606:4700:110::99",
				Server:     "162.159.198.250",
				Port:       masquePorts[j%len(masquePorts)],
				Generation: 99,
			})
		}
		if err := SaveLayout(dir, l, draining); err != nil {
			t.Fatalf("trial %d: SaveLayout: %v", i, err)
		}

		regCalls := 0
		reloaded, err := EnsureLayout(dir, spec, func(name string) (warp.Identity, error) {
			regCalls++
			return propReg(name)
		})
		if err != nil {
			t.Fatalf("trial %d: reload EnsureLayout: %v", i, err)
		}
		if regCalls != 0 {
			t.Fatalf("trial %d: reload made %d Registrar calls, want 0", i, regCalls)
		}
		if len(reloaded.Devices) != len(l.Devices) {
			t.Fatalf("trial %d: reloaded %d devices, want %d (draining not dropped)", i, len(reloaded.Devices), len(l.Devices))
		}
		for _, d := range reloaded.Devices {
			if strings.HasPrefix(d.Name, "warp-drain-") {
				t.Fatalf("trial %d: draining device %s survived reload", i, d.Name)
			}
		}
		if fmt.Sprint(reloaded.Targets) != fmt.Sprint(l.Targets) ||
			fmt.Sprint(reloaded.FrontPools) != fmt.Sprint(l.FrontPools) ||
			fmt.Sprint(reloaded.Exits) != fmt.Sprint(l.Exits) {
			t.Fatalf("trial %d: layout mismatch after reload", i)
		}
	}
}

func TestPropDirectNormalizationDeduplicationAndYAMLSafety(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x6f7e50a, 0x6f7e50a1))
	const trials = 300

	baseLayout, err := EnsureLayout(t.TempDir(), Spec{FrontsH3: 1, ExitsH3: 1}, propReg)
	if err != nil {
		t.Fatal(err)
	}

	labels := []string{"alpha", "Beta", "corp", "internal", "svc01", "lan", "test-node"}
	tlds := []string{"com", "ORG", "local", "internal", "net"}
	prefixes := []string{"", "*.", "+.", "."}

	for i := range trials {
		// 1. Domain normalization idempotence & deduplication.
		lbl1 := labels[rng.IntN(len(labels))]
		lbl2 := labels[rng.IntN(len(labels))]
		tld := tlds[rng.IntN(len(tlds))]
		pfx := prefixes[rng.IntN(len(prefixes))]
		dom1 := "  " + pfx + lbl1 + "." + lbl2 + "." + tld + ".  "
		dom2 := strings.ToUpper(pfx) + strings.ToUpper(lbl1) + "." + strings.ToLower(lbl2) + "." + strings.ToLower(tld)

		n1, err := normalizeDirectDomain(dom1)
		if err != nil {
			t.Fatalf("trial %d: normalizeDirectDomain(%q): %v", i, dom1, err)
		}
		n2, err := normalizeDirectDomain(n1)
		if err != nil || n2 != n1 {
			t.Fatalf("trial %d: domain normalization not idempotent: %q -> %q (%v)", i, n1, n2, err)
		}

		// 2. CIDR/IP normalization idempotence (including IPv4-mapped IPv6 and /128).
		var ipStr, ipAlt string
		if rng.IntN(2) == 0 {
			a, b, c, d := byte(10+rng.IntN(200)), byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))
			if rng.IntN(2) == 0 {
				bits := 8 + rng.IntN(25)
				ipStr = fmt.Sprintf("%d.%d.%d.%d/%d", a, b, c, d, bits)
				ipAlt = fmt.Sprintf(" ::ffff:%d.%d.%d.%d/%d ", a, b, c, d, 96+bits)
			} else {
				ipStr = fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
				ipAlt = fmt.Sprintf(" ::ffff:%d.%d.%d.%d/128 ", a, b, c, d)
			}
		} else {
			ipStr = fmt.Sprintf("2001:db8:%x::%x/64", rng.IntN(0xffff), rng.IntN(0xffff))
			ipAlt = " " + strings.ToUpper(ipStr) + " "
		}
		c1, err := parseDirectCIDR(ipStr)
		if err != nil {
			t.Fatalf("trial %d: parseDirectCIDR(%q): %v", i, ipStr, err)
		}
		c2, err := parseDirectCIDR(c1.String())
		if err != nil || c2 != c1 {
			t.Fatalf("trial %d: CIDR normalization not idempotent: %v -> %v (%v)", i, c1, c2, err)
		}

		// 3. Rule normalization idempotence & DIRECT enforcement.
		ruleType := []string{"DOMAIN-SUFFIX", "IP-CIDR", "DST-PORT"}[rng.IntN(3)]
		ruleVal := fmt.Sprintf("svc%d.local", rng.IntN(100))
		if ruleType == "DST-PORT" {
			ruleVal = strconv.Itoa(1000 + rng.IntN(50000))
		}
		noRes := ""
		if rng.IntN(2) == 0 {
			noRes = ",no-resolve"
		}
		rRaw := fmt.Sprintf(" %s , %s , direct %s ", strings.ToLower(ruleType), ruleVal, noRes)
		r1, err := normalizeDirectRule(rRaw)
		if err != nil {
			t.Fatalf("trial %d: normalizeDirectRule(%q): %v", i, rRaw, err)
		}
		r2, err := normalizeDirectRule(r1)
		if err != nil || r2 != r1 {
			t.Fatalf("trial %d: rule normalization not idempotent: %q -> %q (%v)", i, r1, r2, err)
		}
		if !strings.HasSuffix(r1, ",DIRECT") && !strings.HasSuffix(r1, ",DIRECT,no-resolve") {
			t.Fatalf("trial %d: rule %q does not target DIRECT", i, r1)
		}
		if strings.HasPrefix(r1, "MATCH,") || strings.ContainsAny(r1, "\r\n") {
			t.Fatalf("trial %d: unsafe rule %q", i, r1)
		}

		// Deduplication across different spellings.
		var dr DirectRules
		seenD, seenC, seenR := map[string]bool{}, map[netip.Prefix]bool{}, map[string]bool{}
		if err := addUnique(&dr.Domains, seenD, normalizeDirectDomain, dom1, dom2); err != nil {
			t.Fatal(err)
		}
		if err := addUnique(&dr.CIDRs, seenC, parseDirectCIDR, ipStr, ipAlt); err != nil {
			t.Fatal(err)
		}
		if err := addUnique(&dr.Rules, seenR, normalizeDirectRule, rRaw, r1); err != nil {
			t.Fatal(err)
		}
		if len(dr.Domains) != 1 || len(dr.CIDRs) != 1 || len(dr.Rules) != 1 {
			t.Fatalf("trial %d: deduplication failed: dom=%v cidr=%v rule=%v", i, dr.Domains, dr.CIDRs, dr.Rules)
		}

		// Rendered YAML with DirectRules parses cleanly with config.UnmarshalRawConfig.
		raw, err := baseLayout.RenderYAML(RenderOptions{TUN: true, MixedPort: 7890, Direct: dr})
		if err != nil {
			t.Fatalf("trial %d: RenderYAML: %v", i, err)
		}
		if _, err := config.UnmarshalRawConfig(raw); err != nil {
			t.Fatalf("trial %d: UnmarshalRawConfig failed: %v\n%s", i, err, string(raw))
		}
	}
}

func TestPropUpstreamSOCKS5LoopbackRedactionAndH2Forcing(t *testing.T) {
	rng := rand.New(rand.NewPCG(0xa11e8fd, 0xa11e8fd1))
	const trials = 300

	dualLayout, err := EnsureLayout(t.TempDir(), Spec{FrontsH3: 1, ExitsH3: 1, FrontsH2: 1, ExitsH2: 1}, propReg)
	if err != nil {
		t.Fatal(err)
	}

	randCred := func(prefix string) string {
		const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
		var sb strings.Builder
		sb.WriteString(prefix)
		for range 8 {
			sb.WriteByte(alpha[rng.IntN(len(alpha))])
		}
		return sb.String()
	}

	loopbackHosts := []string{
		"localhost", "LOCALHOST.", "sub.localhost",
		"127.0.0.1", "127.12.34.56", "::1", "[::1]", "::ffff:127.0.0.1",
		"0.0.0.0", "::",
	}

	for i := range trials {
		user := randCred("usr_")
		pass := randCred("pwd_")
		port := 1024 + rng.IntN(60000)

		// Valid parse + credential redaction.
		rawURL := fmt.Sprintf("socks5://%s:%s@192.0.2.%d:%d", user, pass, 1+rng.IntN(250), port)
		up, err := ParseUpstreamSOCKS5(rawURL)
		if err != nil {
			t.Fatalf("trial %d: ParseUpstreamSOCKS5(%q): %v", i, rawURL, err)
		}
		red := up.Redacted()
		if strings.Contains(red, user) || strings.Contains(red, pass) {
			t.Fatalf("trial %d: Redacted() leaked credentials: %q", i, red)
		}

		// Invalid URLs with credentials must not leak user or pass in error.
		badURL := fmt.Sprintf("http://%s:%s@192.0.2.1:%d", user, pass, port)
		if _, err := ParseUpstreamSOCKS5(badURL); err == nil {
			t.Fatalf("trial %d: expected error for http scheme", i)
		} else if strings.Contains(err.Error(), user) || strings.Contains(err.Error(), pass) {
			t.Fatalf("trial %d: ParseUpstreamSOCKS5 error leaked credentials: %v", i, err)
		}

		// Loopback guard.
		lh := loopbackHosts[rng.IntN(len(loopbackHosts))]
		lhClean := strings.Trim(lh, "[]")
		upLoop := UpstreamProxy{Server: lhClean, Port: port, Username: user, Password: pass}
		if err := upLoop.ValidateNotLoopback(port); err == nil {
			t.Fatalf("trial %d: ValidateNotLoopback(%q, %d) should reject when mixedPort==port", i, lhClean, port)
		} else if strings.Contains(err.Error(), user) || strings.Contains(err.Error(), pass) {
			t.Fatalf("trial %d: ValidateNotLoopback error leaked credentials: %v", i, err)
		}
		if err := upLoop.ValidateNotLoopback(0); err != nil {
			t.Fatalf("trial %d: ValidateNotLoopback(0) should allow: %v", i, err)
		}
		if err := upLoop.ValidateNotLoopback(port + 1); err != nil {
			t.Fatalf("trial %d: ValidateNotLoopback(%d) should allow: %v", i, port+1, err)
		}

		// RenderYAML with Upstream enabled forces H2 + dialer-proxy on all fronts, preserves exits, sets timeout 10000.
		if i < 50 {
			raw, err := dualLayout.RenderYAML(RenderOptions{MixedPort: port + 1, Upstream: up})
			if err != nil {
				t.Fatalf("trial %d: RenderYAML: %v", i, err)
			}
			var doc struct {
				Proxies []map[string]any `yaml:"proxies"`
				Groups  []struct {
					Name    string `yaml:"name"`
					Timeout int    `yaml:"timeout"`
				} `yaml:"proxy-groups"`
			}
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("trial %d: yaml unmarshal: %v", i, err)
			}
			for _, g := range doc.Groups {
				if g.Timeout != 10000 {
					t.Fatalf("trial %d: group %s timeout=%d, want 10000", i, g.Name, g.Timeout)
				}
			}
			devByName := map[string]Device{}
			for _, d := range dualLayout.Devices {
				devByName[d.Name] = d
			}
			for _, p := range doc.Proxies {
				name, _ := p["name"].(string)
				if name == UpstreamProxyName {
					continue
				}
				d := devByName[name]
				if d.Role == RoleFront {
					if p["dialer-proxy"] != UpstreamProxyName || p["network"] != NetworkH2 {
						t.Fatalf("trial %d: front %s missing upstream dialer/h2: %v", i, name, p)
					}
					if _, hasBBR := p["congestion-controller"]; hasBBR {
						t.Fatalf("trial %d: front %s must not have BBR when upstream enabled", i, name)
					}
				} else {
					if p["dialer-proxy"] != dualLayout.Exits[name] {
						t.Fatalf("trial %d: exit %s dialer-proxy=%v, want %q", i, name, p["dialer-proxy"], dualLayout.Exits[name])
					}
					if deviceNetwork(d) == NetworkH3 {
						if p["congestion-controller"] != "bbr" {
							t.Fatalf("trial %d: H3 exit %s lost bbr", i, name)
						}
					} else if p["network"] != NetworkH2 {
						t.Fatalf("trial %d: H2 exit %s lost h2", i, name)
					}
				}
			}
		}
	}
}

func TestPropDirectRuleYAMLQuoteSafetyOrphanExitAndPortBalanceCE(t *testing.T) {
	baseLayout, err := EnsureLayout(t.TempDir(), Spec{FrontsH3: 1, ExitsH3: 1}, propReg)
	if err != nil {
		t.Fatal(err)
	}

	// Counterexample 3a: colon-space in normalized rule must quote cleanly and parse as a string rule.
	rColon, err := normalizeDirectRule("DOMAIN,foo: bar,DIRECT")
	if err != nil {
		t.Fatalf("normalizeDirectRule: %v", err)
	}
	raw, err := baseLayout.RenderYAML(RenderOptions{MixedPort: 7890, Direct: DirectRules{Rules: []string{rColon}}})
	if err != nil {
		t.Fatalf("RenderYAML with colon-space rule failed: %v", err)
	}
	cfg, err := config.UnmarshalRawConfig(raw)
	if err != nil {
		t.Fatalf("UnmarshalRawConfig failed on colon-space rule: %v\n%s", err, raw)
	}
	var doc struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal rules failed: %v", err)
	}
	if !slices.Contains(doc.Rules, rColon) || len(cfg.Rule) != len(doc.Rules) {
		t.Fatalf("rendered rules lost %q: %v", rColon, doc.Rules)
	}

	// Counterexample 3b: direct control chars / newline injection in DirectRules.Rules is rejected by RenderYAML.
	if _, err := baseLayout.RenderYAML(RenderOptions{
		MixedPort: 7890,
		Direct:    DirectRules{Rules: []string{"DOMAIN,a.com\n  - MATCH,REJECT"}},
	}); err == nil {
		t.Fatal("RenderYAML accepted newline injection in DirectRules.Rules")
	}

	// Counterexample 4: orphan exit in Layout.Devices and out-of-range port are rejected by RenderYAML.
	orphan := baseLayout.Clone()
	orphan.Devices = append(orphan.Devices, Device{
		Role: RoleExit, Network: NetworkH3, Name: "orphan-exit",
		PrivateKey: "priv", PublicKey: "pub", IP: "172.16.0.9", IPv6: "2606:4700:110::9",
		Server: "162.159.198.2", Port: 500,
	})
	if _, err := orphan.RenderYAML(RenderOptions{MixedPort: 7890}); err == nil {
		t.Fatal("RenderYAML accepted orphan exit without dialer-proxy")
	}
	badPort := baseLayout.Clone()
	badPort.Devices[0].Port = 70000
	if _, err := badPort.RenderYAML(RenderOptions{MixedPort: 7890}); err == nil {
		t.Fatal("RenderYAML accepted out-of-range port 70000")
	}

	// I5 regression: ReserveSlot with duplicate roles generates distinct names and endpoints.
	res, err := ReserveSlot(baseLayout.Devices, NetworkH2, 2, []string{RoleExit, RoleExit, RoleExit})
	if err != nil {
		t.Fatalf("ReserveSlot duplicate roles: %v", err)
	}
	seenNames := map[string]bool{}
	for _, d := range res {
		if seenNames[d.Name] {
			t.Fatalf("ReserveSlot produced duplicate name %q", d.Name)
		}
		seenNames[d.Name] = true
	}

	// I3 structural counterexample: multi-generation skewed H3 + H2 pool breaks max-min <= 1.
	var skewed []Device
	for i := range 6 {
		skewed = append(skewed, Device{Role: RoleExit, Network: NetworkH3, Name: fmt.Sprintf("h3-1-%d", i), Server: "162.159.198.1", Port: masquePorts[i], Generation: 1})
	}
	skewed = append(skewed,
		Device{Role: RoleExit, Network: NetworkH3, Name: "h3-2-0", Server: "162.159.198.2", Port: masquePorts[0], Generation: 1},
		Device{Role: RoleExit, Network: NetworkH2, Name: "h2-0", Server: "162.159.198.10", Port: masquePorts[5], Generation: 1},
	)
	g2, err := ReserveSlot(skewed, NetworkH3, 2, []string{RoleExit, RoleExit, RoleExit, RoleExit, RoleExit, RoleExit})
	if err != nil {
		t.Fatalf("ReserveSlot skewed: %v", err)
	}
	genCounts := map[int]int{}
	for _, d := range g2 {
		genCounts[d.Port]++
	}
	if genCounts[masquePorts[6]] != 2 || genCounts[masquePorts[5]] != 0 {
		t.Fatalf("expected structural counterexample genCounts[p6]=2, genCounts[p5]=0, got %v", genCounts)
	}
}
