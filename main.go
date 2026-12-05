package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"

	"warp-mihomo/internal/buildinfo"
	"warp-mihomo/internal/health"
	"warp-mihomo/internal/pool"
	"warp-mihomo/internal/reload"
	"warp-mihomo/internal/warp"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: warp-mihomo <run|enroll|health|version> [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "enroll":
		err = enroll(os.Args[2:])
	case "health":
		var out string
		if out, err = health.Check(); err == nil {
			fmt.Println(out)
		}
	case "version":
		fmt.Print(buildinfo.Text())
	default:
		fmt.Fprintln(os.Stderr, "usage: warp-mihomo <run|enroll|health|version> [flags]")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type runOptions struct {
	pool.Spec
	tun                              bool
	mixedPort                        int
	data, directFile, fallbackRegURL string
	upstream                         pool.UpstreamProxy
}

func run(args []string) error {
	opts, err := flags("run", args)
	if err != nil {
		return err
	}
	interval, err := parseRotateInterval(os.Getenv("WARP_ROTATE"), time.Hour)
	if err != nil {
		return err
	}
	canary, err := rotationCanary()
	if err != nil {
		return err
	}
	direct, err := pool.LoadDirect(opts.data, os.Getenv("WARP_DIRECT"), opts.directFile)
	if err != nil {
		return err
	}
	unlock, err := pool.Lock(opts.data)
	if err != nil {
		return err
	}
	defer unlock()
	reg := newRegistrar(http.DefaultClient, opts.fallbackRegURL, 500*time.Millisecond)
	layout, err := pool.EnsureLayout(opts.data, opts.Spec, func(name string) (warp.Identity, error) { return reg(context.Background(), name) })
	if err != nil {
		return err
	}
	raw, err := layout.RenderYAML(pool.RenderOptions{TUN: opts.tun, Direct: direct, MixedPort: opts.mixedPort, Upstream: opts.upstream})
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(opts.data, "mihomo.yaml")
	if err := pool.WriteConfig(cfgPath, raw); err != nil {
		return err
	}
	C.SetHomeDir(opts.data)
	C.SetConfig(cfgPath)
	if err := hub.Parse(nil); err != nil {
		return err
	}
	if err := ensureMixed(opts.mixedPort); err != nil {
		return err
	}
	defer executor.Shutdown()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var workers sync.WaitGroup
	if interval > 0 {
		cfg, err := executor.ParseWithPath(cfgPath)
		if err != nil {
			return err
		}
		rt, err := reload.Configure(cfg, raw, layout)
		if err != nil {
			return err
		}
		r := &rotation{
			data: opts.data, tun: opts.tun, mixedPort: opts.mixedPort, direct: direct, upstream: opts.upstream,
			canary: canary, regGap: 500 * time.Millisecond, nextID: layout.NextGeneration(),
			layout: layout, inventory: layout.Clone(), runtime: rt,
			register: newRegistrar(markedRegistrationClient(nil), opts.fallbackRegURL, 0), probe: reload.ProbeNode,
		}
		workers.Add(2)
		go func() { defer workers.Done(); r.run(ctx, interval) }()
		go func() { defer workers.Done(); r.reapLoop(ctx, interval) }()
	}
	<-ctx.Done()
	workers.Wait()
	return nil
}
func newRegistrar(client *http.Client, fallback string, gap time.Duration) func(context.Context, string) (warp.Identity, error) {
	var mu sync.Mutex
	var last time.Time
	return func(ctx context.Context, name string) (warp.Identity, error) {
		if gap > 0 {
			mu.Lock()
			if w := gap - time.Since(last); w > 0 {
				time.Sleep(w)
			}
			last = time.Now()
			mu.Unlock()
		}
		return registerOnce(ctx, client, fallback, name)
	}
}
func enroll(args []string) error {
	opts, err := flags("enroll", args)
	if err != nil {
		return err
	}
	unlock, err := pool.Lock(opts.data)
	if err != nil {
		return err
	}
	defer unlock()
	reg := newRegistrar(http.DefaultClient, opts.fallbackRegURL, 500*time.Millisecond)
	devs, err := pool.Ensure(opts.data, opts.Spec, func(name string) (warp.Identity, error) { return reg(context.Background(), name) })
	if err != nil {
		return err
	}
	fmt.Printf("enrolled %d WARP devices in %s\n", len(devs), opts.data)
	return nil
}
func markedRegistrationClient(dial func(context.Context, string, string, int) (net.Conn, error)) *http.Client {
	if dial == nil {
		dial = func(ctx context.Context, netw, addr string, mark int) (net.Conn, error) {
			return dialer.DialContext(ctx, netw, addr, dialer.WithRoutingMark(mark))
		}
	}
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			return dial(ctx, netw, addr, int(dialer.DefaultRoutingMark.Load()))
		},
	}}
}
func registerOnce(ctx context.Context, client *http.Client, fallback, name string) (warp.Identity, error) {
	id, err := warp.RegisterWithClient(ctx, client, name)
	var st *warp.StatusError
	if err == nil || fallback == "" || !(errors.As(err, &st) && st.Code == http.StatusTooManyRequests) {
		return id, err
	}
	if id, fbErr := warp.RegisterFallbackWithClient(ctx, client, fallback, name); fbErr != nil {
		return id, fmt.Errorf("%w (fallback: %v)", err, fbErr)
	} else {
		return id, nil
	}
}
func flags(name string, args []string) (runOptions, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := runOptions{tun: true, mixedPort: 1080, Spec: pool.Spec{FrontsH3: 2, ExitsH3: 3, FrontsH2: 1, ExitsH2: 1}}
	var fallbackStr, upstreamURL string
	fs.StringVar(&o.data, "data", envOr("WARP_DATA", "/var/lib/warp-mihomo"), "state directory")
	fs.IntVar(&o.FrontsH3, "fronts-h3", o.FrontsH3, "H3 front count")
	fs.IntVar(&o.ExitsH3, "exits-h3", o.ExitsH3, "H3 exit count")
	fs.IntVar(&o.FrontsH2, "fronts-h2", o.FrontsH2, "H2 front count")
	fs.IntVar(&o.ExitsH2, "exits-h2", o.ExitsH2, "H2 exit count")
	fs.StringVar(&fallbackStr, "fallback-reg-url", envOr("WARP_FALLBACK_REG_URL", warp.DefaultFallbackRegURL), "429 fallback URL")
	if name == "run" {
		fs.BoolVar(&o.tun, "tun", o.tun, "enable TUN")
		fs.IntVar(&o.mixedPort, "mixed-port", o.mixedPort, "mixed HTTP/SOCKS5 port")
		fs.StringVar(&o.directFile, "direct-file", os.Getenv("WARP_DIRECT_FILE"), "direct rules YAML")
		fs.StringVar(&upstreamURL, "upstream-socks5", os.Getenv("WARP_UPSTREAM_SOCKS5"), "upstream SOCKS5 URL")
	}
	if err := fs.Parse(args); err != nil {
		return runOptions{}, err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if name == "run" && !set["tun"] {
		var err error
		if o.tun, err = envBool("WARP_TUN", true); err != nil {
			return runOptions{}, err
		}
	}
	for _, iv := range []struct {
		flag, env string
		dst       *int
		runOnly   bool
	}{
		{"mixed-port", "WARP_MIXED_PORT", &o.mixedPort, true},
		{"fronts-h3", "WARP_FRONTS_H3", &o.FrontsH3, false}, {"exits-h3", "WARP_EXITS_H3", &o.ExitsH3, false},
		{"fronts-h2", "WARP_FRONTS_H2", &o.FrontsH2, false}, {"exits-h2", "WARP_EXITS_H2", &o.ExitsH2, false},
	} {
		if v := strings.TrimSpace(os.Getenv(iv.env)); (!iv.runOnly || name == "run") && !set[iv.flag] && v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return runOptions{}, fmt.Errorf("%s=%q: %w", iv.env, v, err)
			}
			*iv.dst = n
		}
	}
	if name == "run" {
		if o.mixedPort < 0 || o.mixedPort > 65535 {
			return runOptions{}, fmt.Errorf("mixed port %d out of range", o.mixedPort)
		}
		up, err := pool.ParseUpstreamSOCKS5(upstreamURL)
		if err != nil {
			return runOptions{}, err
		}
		if err := up.ValidateNotLoopback(o.mixedPort); err != nil {
			return runOptions{}, err
		}
		o.upstream = up
	}
	o.fallbackRegURL = normalizeFallback(fallbackStr)
	return o, nil
}
func envOr(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}
func envBool(k string, def bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s=%q: invalid bool", k, os.Getenv(k))
	}
}
func ensureMixed(port int) error {
	if port <= 0 {
		return nil
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return fmt.Errorf("mixed-port %d failed to listen: %w", port, err)
	}
	return c.Close()
}
func normalizeFallback(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "off", "none", "disabled", "0":
		return ""
	}
	return strings.TrimSpace(v)
}
func rotationCanary() (time.Duration, error) {
	return parseRotateInterval(os.Getenv("WARP_ROTATE_CANARY"), 15*time.Second)
}
func parseRotateInterval(raw string, fallback time.Duration) (time.Duration, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "":
		return fallback, nil
	case "0", "off", "false":
		return 0, nil
	default:
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("duration must be >= 0, got %q", v)
		}
		return d, nil
	}
}

var _ = resolver.DefaultResolver
