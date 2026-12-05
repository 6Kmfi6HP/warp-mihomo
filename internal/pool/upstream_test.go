package pool

import (
	"strings"
	"testing"
)

func TestParseUpstreamSOCKS5(t *testing.T) {
	for _, raw := range []string{"", "  ", " OFF ", "None", "dIsAbLeD"} {
		if got, err := ParseUpstreamSOCKS5(raw); err != nil || got != (UpstreamProxy{}) {
			t.Errorf("%q: got %+v, %v, want disabled", raw, got, err)
		}
	}
	for _, tc := range []struct {
		raw      string
		want     UpstreamProxy
		redacted string
	}{
		{" socks5://proxy.example:1080 ", UpstreamProxy{Server: "proxy.example", Port: 1080}, "socks5://proxy.example:1080"},
		{"SOCKS5H://alice:p%40ss%23%3F@[2001:db8::1]:65535", UpstreamProxy{"2001:db8::1", 65535, "alice", "p@ss#?"}, "socks5://***:***@[2001:db8::1]:65535"},
	} {
		got, err := ParseUpstreamSOCKS5(tc.raw)
		if err != nil || !got.Enabled() || got != tc.want || got.Redacted() != tc.redacted {
			t.Errorf("%q: got %+v, redacted %q, err %v", tc.raw, got, got.Redacted(), err)
		}
	}
}

func TestParseUpstreamSOCKS5RejectsInvalidURLs(t *testing.T) {
	for _, raw := range []string{
		"proxy.example:1080", "http://proxy.example:1080", "ss://proxy.example:1080", "socks5:proxy.example:1080",
		"socks5://:1080", "socks5://proxy.example", "socks5://proxy.example:abc", "socks5://proxy.example:0",
		"socks5://proxy.example:65536", "socks5://2001:db8::1:1080", "socks5://proxy.example:1080/",
		"socks5://proxy.example:1080?key=value", "socks5://proxy.example:1080#fragment",
		"socks5://private-user:private-pass%ZZ@proxy.example:1080",
	} {
		_, err := ParseUpstreamSOCKS5(raw)
		if err == nil {
			t.Errorf("accepted %q", raw)
		} else if strings.Contains(err.Error(), "private-user") || strings.Contains(err.Error(), "private-pass") {
			t.Errorf("credentials leaked in %q", err)
		}
	}
}

func TestUpstreamLoopback(t *testing.T) {
	for _, host := range []string{"LOCALHOST", "localhost.", "127.0.0.2", "::1", "::ffff:127.0.0.1"} {
		u := UpstreamProxy{Server: host, Port: 1080}
		if err := u.ValidateNotLoopback(1080); err == nil || !strings.Contains(err.Error(), "mixed-port") {
			t.Errorf("%s: expected mixed-port loop error, got %v", host, err)
		}
		for _, port := range []int{0, 2080} {
			if err := u.ValidateNotLoopback(port); err != nil {
				t.Errorf("%s with mixed port %d: %v", host, port, err)
			}
		}
	}
	if err := (UpstreamProxy{Server: "192.0.2.1", Port: 1080}).ValidateNotLoopback(1080); err != nil {
		t.Fatal(err)
	}
}
