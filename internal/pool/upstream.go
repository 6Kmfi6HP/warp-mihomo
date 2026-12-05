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
	Server             string
	Port               int
	Username, Password string
}

func (u UpstreamProxy) Enabled() bool { return u.Server != "" }
func ParseUpstreamSOCKS5(raw string) (UpstreamProxy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "off") || strings.EqualFold(raw, "none") || strings.EqualFold(raw, "disabled") {
		return UpstreamProxy{}, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Opaque != "" || u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "#") {
		return UpstreamProxy{}, fmt.Errorf("upstream SOCKS5 URL must be socks5://[user:pass@]host:port")
	}
	host, ps, err := net.SplitHostPort(u.Host)
	port, pErr := strconv.Atoi(ps)
	if err != nil || host == "" || pErr != nil || port < 1 || port > 65535 {
		return UpstreamProxy{}, fmt.Errorf("upstream SOCKS5 requires valid host:port")
	}
	up := UpstreamProxy{Server: host, Port: port}
	if u.User != nil {
		up.Username = u.User.Username()
		up.Password, _ = u.User.Password()
	}
	return up, nil
}
func (u UpstreamProxy) ValidateNotLoopback(mixedPort int) error {
	if !u.Enabled() || mixedPort <= 0 || u.Port != mixedPort {
		return nil
	}
	h := strings.Trim(strings.TrimRight(strings.ToLower(u.Server), "."), "[]")
	if a, err := netip.ParseAddr(h); err == nil {
		if a = a.WithZone("").Unmap(); !a.IsLoopback() && !a.IsUnspecified() {
			return nil
		}
	} else if h != "localhost" && !strings.HasSuffix(h, ".localhost") {
		return nil
	}
	return fmt.Errorf("upstream SOCKS5 points back to local mixed-port %d", mixedPort)
}
func (u UpstreamProxy) Redacted() string {
	if !u.Enabled() {
		return "off"
	}
	auth := ""
	if u.Password != "" {
		auth = "***:***@"
	} else if u.Username != "" {
		auth = "***@"
	}
	return "socks5://" + auth + net.JoinHostPort(u.Server, strconv.Itoa(u.Port))
}
