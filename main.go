package main

import (
	"context"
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
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "enroll":
		err = enroll(os.Args[2:])
	case "health":
		err = doHealth()
	case "version":
		if len(os.Args) != 2 {
			usage()
			os.Exit(2)
		}
		fmt.Print(buildinfo.Text())
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: warp-mihomo run|enroll|health [-data dir] [-fronts-h3 n] [-exits-h3 n] [-fronts-h2 n] [-exits-h2 n] [-tun] [-mixed-port port] [-fallback-reg-url url] [-upstream-socks5 url]")
	fmt.Fprintln(os.Stderr, "       warp-mihomo version")
}

type runOptions struct {
	data      string
	frontsH3  int
	exitsH3   int
	frontsH2  int
	exitsH2   int
	tun       bool
	mixedPort int
	upstream  pool.UpstreamProxy
}

func (o runOptions) spec() pool.Spec {
	return pool.Spec{
		FrontsH3: o.frontsH3,
		ExitsH3:  o.exitsH3,
		FrontsH2: o.frontsH2,
		ExitsH2:  o.exitsH2,
	}
}

func run(args []string) error {
	opts, err := flags("run", args)
	if err != nil {
		return err
	}
	if os.Getenv("SKIP_SYSTEM_IPV6_CHECK") == "" {
		os.Setenv("SKIP_SYSTEM_IPV6_CHECK", "1")
	}
	direct, err := pool.LoadDirect(opts.data, os.Getenv("WARP_DIRECT"), os.Getenv("WARP_DIRECT_FILE"))
	if err != nil {
		return err
	}
	unlock, err := pool.Lock(opts.data)
	if err != nil {
		return err
	}
	defer unlock()
	interval, err := rotateEvery()
	if err != nil {
		return err
	}
	canary, err := rotationCanary()
	if err != nil {
		return err
	}
	layout, err := pool.EnsureLayout(opts.data, opts.spec(), enrollOne)
	if err != nil {
		return err
	}
	raw, err := layout.RenderYAML(pool.RenderOptions{TUN: opts.tun, Direct: direct, MixedPort: opts.mixedPort, Upstream: opts.upstream})
	if err != nil {
		return err
	}
	path := filepath.Join(opts.data, "mihomo.yaml")
	C.SetHomeDir(opts.data)
	fmt.Fprintf(os.Stderr, "mihomo %s devices %d (h3: %d fronts/%d exits, h2: %d fronts/%d exits) tun %t mixed-port %d\n", C.Version, len(layout.Devices), opts.frontsH3, opts.exitsH3, opts.frontsH2, opts.exitsH2, opts.tun, opts.mixedPort)
	if opts.upstream.Enabled() {
		fmt.Fprintf(os.Stderr, "upstream %s (front=h2)\n", opts.upstream.Redacted())
	}
	if len(direct.Domains) > 0 || len(direct.CIDRs) > 0 || len(direct.Rules) > 0 {
		fmt.Fprintf(os.Stderr, "direct bypass: %d domains, %d cidrs, %d rules\n", len(direct.Domains), len(direct.CIDRs), len(direct.Rules))
	}
	cfg, err := executor.ParseWithBytes(raw)
	if err != nil {
		return err
	}
	runtime, err := reload.Configure(cfg, raw, layout)
	if err != nil {
		return err
	}
	hub.ApplyConfig(cfg)
	defer executor.Shutdown()
	if err := ensureMixed(opts.mixedPort); err != nil {
		return err
	}
	if err := pool.WriteConfig(path, raw); err != nil {
		fmt.Fprintf(os.Stderr, "write live mihomo.yaml: %v\n", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	if interval > 0 {
		client := http.DefaultClient
		if opts.tun {
			client = markedRegistrationClient(func(ctx context.Context, network, address string, mark int) (net.Conn, error) {
				return dialer.DialContext(ctx, network, address, dialer.WithRoutingMark(mark), dialer.WithResolver(resolver.ProxyServerHostResolver))
			})
			defer client.CloseIdleConnections()
		}
		r := &rotation{
			layout: layout, inventory: layout.Clone(), nextID: layout.NextGeneration(),
			data: opts.data, tun: opts.tun, mixedPort: opts.mixedPort, direct: direct, upstream: opts.upstream,
			canary: canary, runtime: runtime,
			register: func(ctx context.Context, name string) (warp.Identity, error) {
				return registerOnce(ctx, client, fallbackRegURL, name)
			},
			probe: reload.ProbeNode,
		}
		workers.Add(2)
		go func() { defer workers.Done(); r.run(ctx, interval) }()
		go func() { defer workers.Done(); r.reapLoop(ctx, interval) }()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	<-sig
	return nil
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
	devices, err := pool.Ensure(opts.data, opts.spec(), enrollOne)
	if err != nil {
		return err
	}
	fmt.Printf("enrolled %d devices\n", len(devices))
	return nil
}

func doHealth() error {
	line, err := health.Check()
	if err != nil {
		return err
	}
	fmt.Println(line)
	return nil
}

var (
	enrollMu   sync.Mutex
	lastEnroll time.Time
)

// fallbackRegURL is set from -fallback-reg-url / WARP_FALLBACK_REG_URL.
// Empty disables the fallback.
var fallbackRegURL = warp.DefaultFallbackRegURL

func markedRegistrationClient(dial func(context.Context, string, string, int) (net.Conn, error)) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return dial(ctx, network, address, int(dialer.DefaultRoutingMark.Load()))
	}
	return &http.Client{Transport: transport}
}

func registerOnce(ctx context.Context, client *http.Client, fallback, name string) (warp.Identity, error) {
	id, err := warp.RegisterWithClient(ctx, client, name)
	if err == nil || fallback == "" || !strings.Contains(err.Error(), "cloudflare 429") {
		return id, err
	}
	id, fallbackErr := warp.RegisterFallbackWithClient(ctx, client, fallback, name)
	if fallbackErr != nil {
		return id, fmt.Errorf("%w (fallback: %v)", err, fallbackErr)
	}
	return id, nil
}

func enrollOne(name string) (warp.Identity, error) {
	enrollMu.Lock()
	defer enrollMu.Unlock()
	const minGap = 500 * time.Millisecond
	if !lastEnroll.IsZero() {
		if wait := minGap - time.Since(lastEnroll); wait > 0 {
			time.Sleep(wait)
		}
	}
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 15 * time.Second)
		}
		var id warp.Identity
		id, err = warp.Register(context.Background(), name)
		lastEnroll = time.Now()
		if err == nil {
			return id, nil
		}
		if !strings.Contains(err.Error(), "cloudflare 429") {
			return warp.Identity{}, err
		}
		fmt.Fprintf(os.Stderr, "enroll %s rate-limited, retrying (%d/2)...\n", name, attempt+1)
		if fallbackRegURL == "" {
			continue
		}
		fbID, fbErr := warp.RegisterFallback(context.Background(), fallbackRegURL, name)
		if fbErr == nil {
			fmt.Fprintf(os.Stderr, "enroll %s enrolled via fallback registration\n", name)
			return fbID, nil
		}
		fmt.Fprintf(os.Stderr, "enroll %s fallback failed: %v\n", name, fbErr)
	}
	return warp.Identity{}, err
}

func flags(name string, args []string) (runOptions, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	data := fs.String("data", getenv("WARP_DATA", "data"), "state directory")
	frontsH3 := fs.Int("fronts-h3", getenvInt("WARP_FRONTS_H3", 2), "H3 front devices in the H3 front pool")
	exitsH3 := fs.Int("exits-h3", getenvInt("WARP_EXITS_H3", 3), "H3 exit devices in warp-pool")
	frontsH2 := fs.Int("fronts-h2", getenvInt("WARP_FRONTS_H2", 1), "H2 front devices in the H2 front pool")
	exitsH2 := fs.Int("exits-h2", getenvInt("WARP_EXITS_H2", 1), "H2 exit devices in warp-pool")
	tun := fs.Bool("tun", getenvBool("WARP_TUN", true), "enable TUN")
	mixedPort := fs.Int("mixed-port", 0, "HTTP and SOCKS5 listen port (0 disables; default 1080 from WARP_MIXED_PORT)")
	fallback := fs.String("fallback-reg-url", getenv("WARP_FALLBACK_REG_URL", warp.DefaultFallbackRegURL), "browser-style registration endpoint used when Cloudflare answers 429 (\"off\" disables)")
	var upstreamURL string
	if name == "run" {
		upstreamURL = os.Getenv("WARP_UPSTREAM_SOCKS5")
		fs.Func("upstream-socks5", "upstream SOCKS5 `URL` (defaults to WARP_UPSTREAM_SOCKS5; off disables)", func(value string) error {
			upstreamURL = value
			return nil
		})
	}
	if err := fs.Parse(args); err != nil {
		return runOptions{}, err
	}
	port := *mixedPort
	if !mixedPortSet(fs) {
		var err error
		port, err = mixedPortFromEnv()
		if err != nil {
			return runOptions{}, err
		}
	} else if port < 0 || port > 65535 {
		return runOptions{}, fmt.Errorf("mixed port %d out of range", port)
	}
	upstream, err := pool.ParseUpstreamSOCKS5(upstreamURL)
	if err != nil {
		return runOptions{}, err
	}
	if err := upstream.ValidateNotLoopback(port); err != nil {
		return runOptions{}, err
	}
	fallbackRegURL = normalizeFallback(*fallback)
	return runOptions{
		data:      *data,
		frontsH3:  *frontsH3,
		exitsH3:   *exitsH3,
		frontsH2:  *frontsH2,
		exitsH2:   *exitsH2,
		tun:       *tun,
		mixedPort: port,
		upstream:  upstream,
	}, nil
}

func mixedPortSet(fs *flag.FlagSet) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "mixed-port" {
			set = true
		}
	})
	return set
}

// ensureMixed fails startup when an enabled mixed listener is not accepting TCP.
// Mihomo logs a bind error and keeps running; UDP bind failure also closes the TCP listener.
func ensureMixed(port int) error {
	if port == 0 {
		return nil
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return fmt.Errorf("mixed port %d is not listening: %w", port, err)
	}
	return conn.Close()
}

func mixedPortFromEnv() (int, error) {
	v := os.Getenv("WARP_MIXED_PORT")
	if v == "" {
		return 1080, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("WARP_MIXED_PORT must be an integer from 0 to 65535")
	}
	return n, nil
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// normalizeFallback maps the disable spellings of -fallback-reg-url to "".
func normalizeFallback(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "off", "none", "disabled", "0":
		return ""
	}
	return strings.TrimSpace(v)
}

func getenvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getenvBool(key string, fallback bool) bool {
	switch os.Getenv(key) {
	case "":
		return fallback
	case "0", "false", "no":
		return false
	default:
		return true
	}
}

func rotateEvery() (time.Duration, error) {
	switch v := os.Getenv("WARP_ROTATE"); v {
	case "":
		return time.Hour, nil
	case "0":
		return 0, nil
	default:
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("WARP_ROTATE: %w", err)
		}
		if d < 0 {
			return 0, fmt.Errorf("WARP_ROTATE must be >= 0")
		}
		return d, nil
	}
}
