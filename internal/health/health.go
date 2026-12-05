// Package health checks that traffic from this process leaves through WARP.
package health

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func Check() (string, error) {
	res, err := (&http.Client{Timeout: 15 * time.Second}).Get("https://1.1.1.1/cdn-cgi/trace")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("trace %s", res.Status)
	}
	var ip, warp string
	for line := range strings.SplitSeq(string(body), "\n") {
		switch k, v, _ := strings.Cut(line, "="); k {
		case "ip":
			ip = v
		case "warp":
			warp = v
		}
	}
	if warp != "on" {
		return "", fmt.Errorf("warp=%s ip=%s", warp, ip)
	}
	return "warp=on ip=" + ip, nil
}
