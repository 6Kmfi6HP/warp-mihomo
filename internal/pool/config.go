package pool

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	localSet        = "warp-local"
	directDomainSet = "warp-direct-domain"
	yamlHead        = "mode: rule\nlog-level: info\nipv6: true\nfind-process-mode: off\ngeo-auto-update: false\n\ntun:\n  enable: "
	yamlTunMid      = "\n  stack: mips\n  auto-route: true\n  auto-detect-interface: true\n"
	yamlDNSHead     = "\ndns:\n  enable: true\n  ipv6: true\n  enhanced-mode: redir-host\n  respect-rules: true\n  default-nameserver:\n    - 1.1.1.1\n  nameserver:\n    - \"https://1.1.1.1/dns-query#" + PoolName + "\"\n"
)

type RenderOptions struct {
	TUN       bool
	Direct    DirectRules
	MixedPort int
	Upstream  UpstreamProxy
}

func (l Layout) RenderYAML(opts RenderOptions) ([]byte, error) {
	if err := validateLayout(l); err != nil {
		return nil, err
	}
	if opts.MixedPort < 0 || opts.MixedPort > 65535 {
		return nil, fmt.Errorf("mixed port %d out of range", opts.MixedPort)
	}
	if err := opts.Upstream.ValidateNotLoopback(opts.MixedPort); err != nil {
		return nil, err
	}
	b := make([]byte, 0, 2048+len(l.Devices)*480+len(opts.Direct.Domains)*32+len(opts.Direct.CIDRs)*32+len(opts.Direct.Rules)*48)
	appQ := func(pre, val string) { b = append(strconv.AppendQuote(append(b, pre...), val), '\n') }
	appCIDR := func(c string) {
		k := "  - IP-CIDR,"
		if strings.ContainsRune(c, ':') {
			k = "  - IP-CIDR6,"
		}
		b = append(append(append(b, k...), c...), ",DIRECT,no-resolve\n"...)
	}
	appGroup := func(name string, members []string, timeout int) {
		b = append(strconv.AppendInt(append(append(append(b, "  - name: "...), name...), "\n    type: load-balance\n    strategy: round-robin\n    lazy: false\n    url: https://www.gstatic.com/generate_204\n    expected-status: \"204\"\n    interval: 60\n    timeout: "...), int64(timeout), 10), "\n    proxies:\n"...)
		for _, m := range members {
			b = append(append(append(b, "      - "...), m...), '\n')
		}
	}
	b = append(strconv.AppendBool(append(b, yamlHead...), opts.TUN), yamlTunMid...)
	if opts.TUN {
		b = append(b, "  auto-redirect: true\n  route-exclude-address:\n"...)
		for _, c := range localCIDRs {
			appQ("    - ", c)
		}
		b = append(b, "  route-exclude-address-set:\n    - "+localSet+"\n"...)
	}
	b = append(b, "  dns-hijack:\n    - any:53\n    - tcp://any:53\n"...)
	if opts.MixedPort > 0 {
		b = append(strconv.AppendInt(append(b, "mixed-port: "...), int64(opts.MixedPort), 10), "\nbind-address: '*'\nallow-lan: true\n"...)
	}
	b = append(b, yamlDNSHead...)
	if len(opts.Direct.Domains) > 0 {
		b = append(b, "  nameserver-policy:\n    \"rule-set:"+directDomainSet+"\":\n      - \"https://1.1.1.1/dns-query#DIRECT\"\n"...)
	}
	b = append(b, "  proxy-server-nameserver:\n    - 1.1.1.1\n\nproxies:\n"...)
	timeout := 5000
	if u := opts.Upstream; u.Enabled() {
		timeout = 10000
		b = append(b, "  - name: "+UpstreamProxyName+"\n    type: socks5\n"...)
		appQ("    server: ", u.Server)
		b = append(strconv.AppendInt(append(b, "    port: "...), int64(u.Port), 10), "\n    udp: false\n"...)
		if u.Username != "" {
			appQ("    username: ", u.Username)
		}
		if u.Password != "" {
			appQ("    password: ", u.Password)
		}
	}
	for _, d := range l.Devices {
		if d.Name == "" || d.PrivateKey == "" || d.PublicKey == "" || d.Server == "" || d.IP == "" || d.IPv6 == "" || d.Port < 1 || d.Port > 65535 {
			return nil, fmt.Errorf("device %q is incomplete", d.Name)
		}
		dialer, net := l.Exits[d.Name], deviceNetwork(d)
		if dialer != "" && d.Role != RoleExit {
			return nil, fmt.Errorf("device %s cannot dial through the front", d.Name)
		}
		if dialer == "" && d.Role == RoleExit {
			return nil, fmt.Errorf("exit %s has no front group", d.Name)
		}
		if opts.Upstream.Enabled() && d.Role == RoleFront {
			dialer, net = UpstreamProxyName, NetworkH2
		}
		b = append(append(append(b, "  - name: "...), d.Name...), "\n    type: masque\n"...)
		appQ("    server: ", d.Server)
		b = append(strconv.AppendInt(append(b, "    port: "...), int64(d.Port), 10), '\n')
		appQ("    private-key: ", d.PrivateKey)
		appQ("    public-key: ", d.PublicKey)
		appQ("    ip: ", d.IP)
		appQ("    ipv6: ", d.IPv6)
		b = append(b, "    mtu: 1280\n    udp: true\n"...)
		switch net {
		case NetworkH3:
			b = append(b, "    congestion-controller: bbr\n    bbr-profile: standard\n"...)
		case NetworkH2:
			b = append(b, "    network: h2\n"...)
		default:
			return nil, fmt.Errorf("device %s has unsupported network %q", d.Name, net)
		}
		b = append(b, "    sni: consumer-masque.cloudflareclient.com\n    remote-dns-resolve: true\n"...)
		if dialer != "" {
			b = append(append(append(b, "    dialer-proxy: "...), dialer...), '\n')
		}
		b = append(b, "    dns:\n      - 1.1.1.1\n      - 1.0.0.1\n"...)
	}
	b = append(b, "\nproxy-groups:\n"...)
	for _, g := range l.GroupNames() {
		appGroup(g, l.FrontPools[g], timeout)
	}
	appGroup(PoolName, l.ExitNames(), timeout)
	if opts.TUN || len(opts.Direct.Domains) > 0 {
		b = append(b, "\nrule-providers:\n"...)
		if opts.TUN {
			b = append(b, "  "+localSet+":\n    type: inline\n    behavior: ipcidr\n    payload:\n"...)
			for _, c := range localCIDRs {
				appQ("      - ", c)
			}
		}
		if len(opts.Direct.Domains) > 0 {
			b = append(b, "  "+directDomainSet+":\n    type: inline\n    behavior: domain\n    payload:\n"...)
			for _, d := range opts.Direct.Domains {
				appQ("      - ", d)
			}
		}
	}
	b = append(b, "\nrules:\n"...)
	for _, c := range localCIDRs {
		appCIDR(c)
	}
	if len(opts.Direct.Domains) > 0 {
		b = append(b, "  - RULE-SET,"+directDomainSet+",DIRECT\n"...)
	}
	for _, p := range opts.Direct.CIDRs {
		if !p.IsValid() || badControl(p.String()) {
			return nil, fmt.Errorf("invalid direct CIDR %v", p)
		}
		appCIDR(p.String())
	}
	for _, r := range opts.Direct.Rules {
		if badControl(r) {
			return nil, fmt.Errorf("invalid direct rule %q", r)
		}
		appQ("  - ", r)
	}
	return append(b, "  - MATCH,"+PoolName+"\n"...), nil
}

var localCIDRs = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "::/127", "fc00::/7", "fe80::/10"}
