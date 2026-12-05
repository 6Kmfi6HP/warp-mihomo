package pool

import (
	"fmt"
	"strconv"
	"strings"
)

type RenderOptions struct {
	TUN       bool
	Direct    DirectRules
	MixedPort int
	Upstream  UpstreamProxy
}

// YAML renders a mihomo config without custom bypass rules.
func YAML(devices []Device, tun bool) ([]byte, error) {
	return YAMLWithDirect(devices, tun, DirectRules{}, 0)
}

// YAMLWithDirect renders a mihomo config. Each enabled protocol track (H3 with
// BBR and H2) gets its own direct front load-balance pool, and each exit dials
// through the matching front pool. One unified warp-pool load-balances across
// all H3 and H2 exits.
// With TUN, auto-redirect mark mode captures public egress, including sockets
// bound to a namespace address. Local destinations are excluded before DNS
// hijack and stay on the container network. Custom direct targets bypass
// warp-pool via DIRECT (and direct DoH resolution for domain entries). Mihomo
// marks its own dials so the fronts and DIRECT dials still leave through the
// container NIC.
func YAMLWithDirect(devices []Device, tun bool, direct DirectRules, mixedPort int) ([]byte, error) {
	layout, err := NewLayout(devices)
	if err != nil {
		return nil, err
	}
	return layout.YAML(tun, direct, mixedPort)
}

// YAML renders the committed layout, including any front pools still used by active exits.
// mixedPort 0 leaves the process without an inbound proxy. A positive port is a
// mixed HTTP and SOCKS5 listener on every interface, so the host and other
// containers can dial it the way warp-docker's GOST :1080 does.
func (layout Layout) YAML(tun bool, direct DirectRules, mixedPort int) ([]byte, error) {
	return layout.RenderYAML(RenderOptions{TUN: tun, Direct: direct, MixedPort: mixedPort})
}

// RenderYAML renders the layout with the process's routing options.
func (layout Layout) RenderYAML(opts RenderOptions) ([]byte, error) {
	tun, direct, mixedPort := opts.TUN, opts.Direct, opts.MixedPort
	if mixedPort < 0 || mixedPort > 65535 {
		return nil, fmt.Errorf("mixed port %d out of range", mixedPort)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "allow-lan: %t\n", mixedPort > 0)
	if mixedPort > 0 {
		fmt.Fprintf(&b, "mixed-port: %d\n", mixedPort)
		b.WriteString("bind-address: '*'\n")
	}
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: info\n")
	b.WriteString("ipv6: true\n")
	b.WriteString("find-process-mode: off\n")
	b.WriteString("geo-auto-update: false\n")
	b.WriteString("\n")
	b.WriteString("tun:\n")
	fmt.Fprintf(&b, "  enable: %t\n", tun)
	b.WriteString("  stack: mips\n")
	b.WriteString("  auto-route: true\n")
	b.WriteString("  auto-detect-interface: true\n")
	if tun {
		b.WriteString("  auto-redirect: true\n")
		b.WriteString("  route-exclude-address:\n")
		for _, cidr := range localCIDRs {
			b.WriteString("    - " + strconv.Quote(cidr) + "\n")
		}
		b.WriteString("  route-exclude-address-set:\n")
		b.WriteString("    - " + localSet + "\n")
	}
	b.WriteString("  dns-hijack:\n")
	b.WriteString("    - any:53\n")
	b.WriteString("    - tcp://any:53\n")
	b.WriteString("\n")
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  ipv6: true\n")
	b.WriteString("  enhanced-mode: redir-host\n")
	b.WriteString("  respect-rules: true\n")
	b.WriteString("  default-nameserver:\n")
	b.WriteString("    - 1.1.1.1\n")
	b.WriteString("  nameserver:\n")
	b.WriteString("    - \"https://1.1.1.1/dns-query#" + PoolName + "\"\n")
	if len(direct.Domains) > 0 {
		b.WriteString("  nameserver-policy:\n")
		fmt.Fprintf(&b, "    \"rule-set:%s\":\n", directDomainSet)
		b.WriteString("      - \"https://1.1.1.1/dns-query#DIRECT\"\n")
	}
	b.WriteString("  proxy-server-nameserver:\n")
	b.WriteString("    - 1.1.1.1\n")
	b.WriteString("\n")
	b.WriteString("proxies:\n")
	timeout := 5000
	if u := opts.Upstream; u.Enabled() {
		b.WriteString("  - name: " + UpstreamProxyName + "\n")
		b.WriteString("    type: socks5\n")
		fmt.Fprintf(&b, "    server: %s\n    port: %d\n", strconv.Quote(u.Server), u.Port)
		b.WriteString("    udp: false\n")
		if u.Username != "" {
			fmt.Fprintf(&b, "    username: %s\n", strconv.Quote(u.Username))
		}
		if u.Password != "" {
			fmt.Fprintf(&b, "    password: %s\n", strconv.Quote(u.Password))
		}
		timeout = 10000
	}
	for _, d := range layout.Devices {
		if err := writeProxy(&b, d, layout.Exits[d.Name], opts.Upstream.Enabled()); err != nil {
			return nil, err
		}
	}
	b.WriteString("\n")
	b.WriteString("proxy-groups:\n")
	for _, group := range layout.GroupNames() {
		writeLoadBalanceGroup(&b, group, false, timeout, layout.FrontPools[group])
	}
	writeLoadBalanceGroup(&b, PoolName, false, timeout, layout.ExitNames())
	b.WriteString("\n")
	if tun || len(direct.Domains) > 0 {
		b.WriteString("rule-providers:\n")
		if tun {
			b.WriteString("  " + localSet + ":\n")
			b.WriteString("    type: inline\n")
			b.WriteString("    behavior: ipcidr\n")
			b.WriteString("    payload:\n")
			for _, cidr := range localCIDRs {
				b.WriteString("      - " + strconv.Quote(cidr) + "\n")
			}
		}
		if len(direct.Domains) > 0 {
			b.WriteString("  " + directDomainSet + ":\n")
			b.WriteString("    type: inline\n")
			b.WriteString("    behavior: domain\n")
			b.WriteString("    payload:\n")
			for _, domain := range direct.Domains {
				b.WriteString("      - " + strconv.Quote(domain) + "\n")
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("rules:\n")
	for _, cidr := range localCIDRs {
		kind := "IP-CIDR"
		if strings.Contains(cidr, ":") {
			kind = "IP-CIDR6"
		}
		fmt.Fprintf(&b, "  - %s,%s,DIRECT,no-resolve\n", kind, cidr)
	}
	if len(direct.Domains) > 0 {
		fmt.Fprintf(&b, "  - RULE-SET,%s,DIRECT\n", directDomainSet)
	}
	for _, prefix := range direct.CIDRs {
		kind := "IP-CIDR"
		if prefix.Addr().Is6() {
			kind = "IP-CIDR6"
		}
		fmt.Fprintf(&b, "  - %s,%s,DIRECT,no-resolve\n", kind, prefix.String())
	}
	for _, rule := range direct.Rules {
		b.WriteString("  - " + rule + "\n")
	}
	b.WriteString("  - MATCH," + PoolName + "\n")
	return []byte(b.String()), nil
}

func writeLoadBalanceGroup(b *strings.Builder, name string, lazy bool, timeout int, members []string) {
	b.WriteString("  - name: " + name + "\n")
	b.WriteString("    type: load-balance\n")
	b.WriteString("    strategy: round-robin\n")
	fmt.Fprintf(b, "    lazy: %t\n", lazy)
	b.WriteString("    url: https://www.gstatic.com/generate_204\n")
	b.WriteString("    expected-status: \"204\"\n")
	b.WriteString("    interval: 60\n")
	fmt.Fprintf(b, "    timeout: %d\n", timeout)
	b.WriteString("    proxies:\n")
	for _, name := range members {
		b.WriteString("      - " + name + "\n")
	}
}

func writeProxy(b *strings.Builder, d Device, dialer string, upstream bool) error {
	if d.Name == "" || d.PrivateKey == "" || d.PublicKey == "" || d.Server == "" || d.IP == "" || d.IPv6 == "" || d.Port == 0 {
		return fmt.Errorf("device %q is incomplete", d.Name)
	}
	if dialer != "" && d.Role != RoleExit {
		return fmt.Errorf("device %s cannot dial through the front", d.Name)
	}
	net := deviceNetwork(d)
	if upstream && d.Role == RoleFront {
		dialer = UpstreamProxyName
		net = NetworkH2
	}
	fmt.Fprintf(b, "  - name: %s\n", d.Name)
	b.WriteString("    type: masque\n")
	fmt.Fprintf(b, "    server: %s\n", strconv.Quote(d.Server))
	fmt.Fprintf(b, "    port: %d\n", d.Port)
	fmt.Fprintf(b, "    private-key: %s\n", strconv.Quote(d.PrivateKey))
	fmt.Fprintf(b, "    public-key: %s\n", strconv.Quote(d.PublicKey))
	fmt.Fprintf(b, "    ip: %s\n", strconv.Quote(d.IP))
	fmt.Fprintf(b, "    ipv6: %s\n", strconv.Quote(d.IPv6))
	b.WriteString("    mtu: 1280\n")
	b.WriteString("    udp: true\n")
	switch net {
	case NetworkH3:
		// Omit network so mihomo uses default QUIC/HTTP3 CONNECT-IP with BBR.
		b.WriteString("    congestion-controller: bbr\n")
		b.WriteString("    bbr-profile: standard\n")
	case NetworkH2:
		b.WriteString("    network: h2\n")
	default:
		return fmt.Errorf("device %s has unsupported network %q", d.Name, net)
	}
	b.WriteString("    sni: consumer-masque.cloudflareclient.com\n")
	b.WriteString("    remote-dns-resolve: true\n")
	if dialer != "" {
		b.WriteString("    dialer-proxy: " + dialer + "\n")
	}
	b.WriteString("    dns:\n")
	b.WriteString("      - 1.1.1.1\n")
	b.WriteString("      - 1.0.0.1\n")
	return nil
}

const (
	localSet        = "warp-local"
	directDomainSet = "warp-direct-domain"
)

// localCIDRs are destinations that stay on the container network. The same
// list is installed before sing-tun's DNS hijack and as the rule-provider that
// enables auto-redirect mark mode. Prefixes must not touch: sing-tun encodes
// each range as [start, end), so an end that equals the next start is rejected.
// A range ending at the last address is also rejected. 198.18.0.0/15 is this
// stack's TUN range.
var localCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"::/127",
	"fc00::/7",
	"fe80::/10",
}
