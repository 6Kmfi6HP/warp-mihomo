package pool

import (
	"os"
	"path/filepath"
	"testing"

	"warp-mihomo/internal/warp"
)

func BenchmarkPickH2OctetHighOccupancy(b *testing.B) {
	used := make(map[int]bool, 241)
	for o := 3; o < 243; o++ {
		used[o] = true
	}
	b.ReportAllocs()
	for b.Loop() {
		oct, err := pickH2Octet(used)
		if err != nil || oct < 243 || oct > 254 {
			b.Fatalf("pickH2Octet = %d, %v", oct, err)
		}
		delete(used, oct)
	}
}

func BenchmarkReserveSlot(b *testing.B) {
	used := []Device{
		{Role: RoleFront, Network: NetworkH3, Generation: 1, Name: "warp-front-h3-g1-1", Server: "162.159.198.1", Port: 4443},
		{Role: RoleFront, Network: NetworkH3, Generation: 1, Name: "warp-front-h3-g1-2", Server: "162.159.198.2", Port: 8443},
		{Role: RoleExit, Network: NetworkH3, Generation: 1, Name: "warp-exit-h3-g1-1", Server: "162.159.198.1", Port: 500},
		{Role: RoleExit, Network: NetworkH3, Generation: 1, Name: "warp-exit-h3-g1-2", Server: "162.159.198.2", Port: 1701},
		{Role: RoleExit, Network: NetworkH3, Generation: 1, Name: "warp-exit-h3-g1-3", Server: "162.159.198.1", Port: 4500},
		{Role: RoleFront, Network: NetworkH2, Generation: 1, Name: "warp-front-h2-g1-1", Server: "162.159.198.10", Port: 8095},
		{Role: RoleExit, Network: NetworkH2, Generation: 1, Name: "warp-exit-h2-g1-1", Server: "162.159.198.11", Port: 443},
	}
	b.ReportAllocs()
	for b.Loop() {
		res, err := ReserveSlot(used, NetworkH3, 2, []string{RoleFront, RoleExit})
		if err != nil || len(res) != 2 {
			b.Fatalf("ReserveSlot = %v, %v", res, err)
		}
	}
}

func BenchmarkLayoutRenderYAML(b *testing.B) {
	layout, err := NewLayout([]Device{
		mustDeviceForBench(RoleFront, NetworkH3, "warp-front-h3-1", "162.159.198.1", 4443),
		mustDeviceForBench(RoleFront, NetworkH3, "warp-front-h3-2", "162.159.198.2", 8443),
		mustDeviceForBench(RoleFront, NetworkH2, "warp-front-h2-1", "162.159.198.10", 500),
		mustDeviceForBench(RoleExit, NetworkH3, "warp-exit-h3-1", "162.159.198.1", 1701),
		mustDeviceForBench(RoleExit, NetworkH3, "warp-exit-h3-2", "162.159.198.2", 4500),
		mustDeviceForBench(RoleExit, NetworkH3, "warp-exit-h3-3", "162.159.198.1", 8095),
		mustDeviceForBench(RoleExit, NetworkH2, "warp-exit-h2-1", "162.159.198.11", 443),
	})
	if err != nil {
		b.Fatal(err)
	}
	opts := RenderOptions{
		TUN:       true,
		MixedPort: 1080,
		Upstream:  UpstreamProxy{Server: "proxy.example", Port: 1081, Username: "u", Password: "p"},
	}
	b.ReportAllocs()
	for b.Loop() {
		raw, err := layout.RenderYAML(opts)
		if err != nil || len(raw) == 0 {
			b.Fatalf("RenderYAML = %d, %v", len(raw), err)
		}
	}
}

func BenchmarkLoadDirect(b *testing.B) {
	dir := b.TempDir()
	yamlBody := "domains:\n  - www.googleapis.com\n  - .googleusercontent.com\n  - '*.gstatic.com'\ncidrs:\n  - 203.0.113.0/24\n  - 198.51.100.7\nrules:\n  - DOMAIN-KEYWORD,rclone\n  - IP-CIDR,192.0.2.0/24,no-resolve\n"
	if err := os.WriteFile(filepath.Join(dir, DefaultDirectFile), []byte(yamlBody), 0o600); err != nil {
		b.Fatal(err)
	}
	env := "drive.googleapis.com,.googleusercontent.com,2001:db8:1::/48"
	b.ReportAllocs()
	for b.Loop() {
		d, err := LoadDirect(dir, env, "")
		if err != nil || len(d.Domains) == 0 {
			b.Fatalf("LoadDirect = %+v, %v", d, err)
		}
	}
}

func BenchmarkEnsure(b *testing.B) {
	spec := Spec{FrontsH3: 2, ExitsH3: 3, FrontsH2: 1, ExitsH2: 1}
	reg := func(name string) (warp.Identity, error) {
		return warp.Identity{
			PrivateKey: "priv-" + name,
			PublicKey:  "pub-" + name,
			IP:         "172.16.0.2",
			IPv6:       "2606:4700:110::1",
		}, nil
	}
	// Pre-populate a directory once, then benchmark idempotent Ensure (fast load)
	// vs fresh Ensure in temp dirs. Here we benchmark fresh Ensure to exercise
	// endpoint pool + deficit enrollment.
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		dir := b.TempDir()
		b.StartTimer()
		devs, err := Ensure(dir, spec, reg)
		if err != nil || len(devs) != 7 {
			b.Fatalf("Ensure = %d, %v", len(devs), err)
		}
	}
}

func mustDeviceForBench(role, network, name, server string, port int) Device {
	return Device{
		Role: role, Network: network, Name: name,
		PrivateKey: "priv", PublicKey: "pub",
		IP: "172.16.0.2", IPv6: "2606:4700:110::1",
		Server: server, Port: port,
	}
}
