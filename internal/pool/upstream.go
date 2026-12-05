package pool

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const UpstreamProxyName = "warp-upstream"

type UpstreamProxy struct {
	Server   string
	Port     int
	Username string
	Password string
}

func (u UpstreamProxy) Enabled() bool { return u.Server != "" }

func ParseUpstreamSOCKS5(raw string) (UpstreamProxy, error) {
	raw = strings.TrimSpace(raw)
	switch strings.ToLower(raw) {
	case "", "off", "none", "disabled":
		return UpstreamProxy{}, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "socks5" && parsed.Scheme != "socks5h") || parsed.Opaque != "" {
		return UpstreamProxy{}, fmt.Errorf("upstream must be a socks5:// or socks5h:// URL")
	}
	if parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(raw, "#") {
		return UpstreamProxy{}, fmt.Errorf("upstream SOCKS5 URL cannot contain a path, query, or fragment")
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil || host == "" {
		return UpstreamProxy{}, fmt.Errorf("upstream SOCKS5 URL requires a host and port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return UpstreamProxy{}, fmt.Errorf("upstream SOCKS5 port must be from 1 to 65535")
	}
	password, _ := parsed.User.Password()
	return UpstreamProxy{Server: host, Port: port, Username: parsed.User.Username(), Password: password}, nil
}

func (u UpstreamProxy) ValidateNotLoopback(mixedPort int) error {
	if !u.Enabled() || mixedPort <= 0 || u.Port != mixedPort {
		return nil
	}
	addr, _ := netip.ParseAddr(u.Server)
	if strings.EqualFold(strings.TrimSuffix(u.Server, "."), "localhost") || addr.Unmap().IsLoopback() {
		return fmt.Errorf("upstream SOCKS5 points back to the local mixed-port listener on port %d", mixedPort)
	}
	return nil
}

func (u UpstreamProxy) Redacted() string {
	if !u.Enabled() {
		return "off"
	}
	auth := ""
	if u.Username != "" || u.Password != "" {
		auth = "***@"
		if u.Password != "" {
			auth = "***:***@"
		}
	}
	return "socks5://" + auth + net.JoinHostPort(u.Server, strconv.Itoa(u.Port))
}
