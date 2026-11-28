// Package reload stages verified MASQUE outbounds and updates mihomo's
// proxy maps without recreating its TUN listener.
package reload

import (
	"io"
	"maps"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

func cloneProxies(in map[string]C.Proxy) map[string]C.Proxy {
	out := make(map[string]C.Proxy, len(in))
	maps.Copy(out, in)
	return out
}

func closeProvider(provider P.ProxyProvider) {
	if closer, ok := provider.(io.Closer); ok {
		_ = closer.Close()
	}
}
