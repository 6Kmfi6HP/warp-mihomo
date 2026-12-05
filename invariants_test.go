package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestInvariantsStatic enforces repo-wide architecture invariants mechanically:
//   - internal/reload must never call config.Parse (in mihomo it temporarily
//     writes dialer.DefaultRoutingMark, clearing auto-redirect mark exemption
//     during live dials); it must parse proxies/groups via UnmarshalRawConfig.
//   - Production code outside tests must not read tunnel.Proxies() directly
//     (mihomo's map getter is unlocked relative to UpdateProxies); live dialers
//     and DNS must go through reload.Runtime / switchPool / frontDialer.
//   - compose.yaml must bind WARP_MIXED_PUBLISH to host loopback by default,
//     configure public DNS (not Docker 127.0.0.11) for TUN dns-hijack, require
//     NET_ADMIN + /dev/net/tun, and have app share warp-mihomo's netns without
//     its own ports block.
func TestInvariantsStatic(t *testing.T) {
	t.Run("no config.Parse in internal/reload", func(t *testing.T) {
		entries, err := os.ReadDir(filepath.Join("internal", "reload"))
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join("internal", "reload", name)
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "config" && sel.Sel.Name == "Parse" {
					t.Errorf("%s:%d calls config.Parse; use config.UnmarshalRawConfig to preserve dialer.DefaultRoutingMark", path, fset.Position(sel.Pos()).Line)
				}
				return true
			})
		}
	})

	t.Run("no direct tunnel.Proxies reads in production code", func(t *testing.T) {
		fset := token.NewFileSet()
		err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "tunnel" && sel.Sel.Name == "Proxies" {
					t.Errorf("%s:%d calls tunnel.Proxies() directly; route through reload.Runtime / switchPool / frontDialer", path, fset.Position(sel.Pos()).Line)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("compose.yaml security and TUN wiring", func(t *testing.T) {
		raw, err := os.ReadFile("compose.yaml")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Services map[string]struct {
				CapAdd      []string          `yaml:"cap_add"`
				Devices     []string          `yaml:"devices"`
				DNS         []string          `yaml:"dns"`
				Ports       []string          `yaml:"ports"`
				NetworkMode string            `yaml:"network_mode"`
				Environment map[string]string `yaml:"environment"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse compose.yaml: %v", err)
		}
		wm, ok := doc.Services["warp-mihomo"]
		if !ok {
			t.Fatal("compose.yaml missing warp-mihomo service")
		}
		if !contains(wm.CapAdd, "NET_ADMIN") {
			t.Errorf("warp-mihomo missing NET_ADMIN cap_add: %v", wm.CapAdd)
		}
		if !contains(wm.Devices, "/dev/net/tun:/dev/net/tun") {
			t.Errorf("warp-mihomo missing /dev/net/tun device mapping: %v", wm.Devices)
		}
		if len(wm.DNS) == 0 {
			t.Error("warp-mihomo must set public dns so lookups hit port 53 TUN hijack instead of Docker 127.0.0.11")
		}
		for _, dns := range wm.DNS {
			if strings.HasPrefix(dns, "127.") {
				t.Errorf("warp-mihomo dns %q is loopback and bypasses TUN hijack", dns)
			}

		}
		if len(wm.Ports) == 0 || !strings.Contains(wm.Ports[0], "127.0.0.1:1080:1080") {
			t.Errorf("warp-mihomo default port publish must bind host loopback 127.0.0.1:1080:1080, got %v", wm.Ports)
		}
		if wm.Environment["SKIP_SYSTEM_IPV6_CHECK"] != "1" {
			t.Errorf("warp-mihomo should set SKIP_SYSTEM_IPV6_CHECK=1, got %q", wm.Environment["SKIP_SYSTEM_IPV6_CHECK"])
		}
		app, ok := doc.Services["app"]
		if !ok {
			t.Fatal("compose.yaml missing app service")
		}
		if app.NetworkMode != "service:warp-mihomo" {
			t.Errorf("app network_mode = %q, want service:warp-mihomo", app.NetworkMode)
		}
		if len(app.Ports) != 0 {
			t.Errorf("app sharing network_mode: service:warp-mihomo must not declare ports: %v", app.Ports)
		}
	})

	t.Run("RenderOptions passed by rotation matches main.go", func(t *testing.T) {
		fset := token.NewFileSet()
		collect := func(file string) []string {
			f, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				sel, ok := lit.Type.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "RenderOptions" {
					return true
				}
				var names []string
				for _, elt := range lit.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok {
							names = append(names, id.Name)
						}
					}
				}
				if len(names) > len(out) {
					out = names
				}
				return true
			})
			return out
		}
		mainFields := collect("main.go")
		rotFields := collect("rotation.go")
		if len(mainFields) == 0 || len(mainFields) != len(rotFields) {
			t.Fatalf("RenderOptions field mismatch between main.go %v and rotation.go %v", mainFields, rotFields)
		}
	})
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
