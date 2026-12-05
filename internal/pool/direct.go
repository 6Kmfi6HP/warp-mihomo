package pool

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/component/trie"
	"go.yaml.in/yaml/v3"
)

const DefaultDirectFile = "direct.yaml"

type DirectRules struct {
	Domains, Rules []string
	CIDRs          []netip.Prefix
}

func addUnique[T comparable](dst *[]T, seen map[T]bool, norm func(string) (T, error), vals ...string) error {
	for _, s := range vals {
		v, err := norm(s)
		if err != nil {
			return err
		}
		if !seen[v] {
			seen[v] = true
			*dst = append(*dst, v)
		}
	}
	return nil
}
func LoadDirect(dir, envList, filePath string) (DirectRules, error) {
	var out DirectRules
	seenDom, seenCIDR, seenRule := map[string]bool{}, map[netip.Prefix]bool{}, map[string]bool{}
	path := strings.TrimSpace(filePath)
	if path == "" {
		path = filepath.Join(dir, DefaultDirectFile)
	}
	if raw, err := os.ReadFile(path); err == nil {
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		var f struct{ Domains, CIDRs, Rules []string }
		if err = dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
			return DirectRules{}, fmt.Errorf("parse %s: %w", path, err)
		}
		if err = errors.Join(
			addUnique(&out.Domains, seenDom, normalizeDirectDomain, f.Domains...),
			addUnique(&out.CIDRs, seenCIDR, parseDirectCIDR, f.CIDRs...),
			addUnique(&out.Rules, seenRule, normalizeDirectRule, f.Rules...),
		); err != nil {
			return DirectRules{}, err
		}
	} else if !errors.Is(err, os.ErrNotExist) || strings.TrimSpace(filePath) != "" {
		return DirectRules{}, err
	}
	for item := range strings.SplitSeq(envList, ",") {
		if item = strings.TrimSpace(item); item != "" && addUnique(&out.CIDRs, seenCIDR, parseDirectCIDR, item) != nil {
			if err := addUnique(&out.Domains, seenDom, normalizeDirectDomain, item); err != nil {
				return DirectRules{}, fmt.Errorf("WARP_DIRECT %q: %w", item, err)
			}
		}
	}
	return out, nil
}
func badControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' })
}
func normalizeDirectDomain(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || badControl(s) || strings.ContainsAny(s, " \t/,:%?#[]") || strings.Contains(s, "://") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	prefix := ""
	if strings.HasPrefix(s, "*.") || strings.HasPrefix(s, "+.") {
		s, prefix = s[2:], "+."
	} else if strings.HasPrefix(s, ".") {
		s, prefix = s[1:], "+."
	}
	if s = strings.TrimSuffix(s, "."); s == "" || strings.ContainsAny(s, "*+") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	if _, err := trie.ValidAndSplitDomain(prefix + s); err != nil {
		return "", fmt.Errorf("invalid domain %q: %w", raw, err)
	}
	return prefix + s, nil
}
func parseDirectCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("invalid cidr or ip %q", raw)
}
func normalizeDirectRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || badControl(s) || strings.ContainsRune(s, '#') {
		return "", fmt.Errorf("invalid rule %q", raw)
	}
	var parts [4]string
	n := 0
	for p := range strings.SplitSeq(s, ",") {
		if n == 4 {
			return "", fmt.Errorf("invalid rule %q: too many fields", raw)
		}
		parts[n], n = strings.TrimSpace(p), n+1
	}
	if n < 2 || parts[0] == "" || parts[1] == "" || strings.EqualFold(parts[0], "MATCH") {
		return "", fmt.Errorf("invalid rule %q", raw)
	}
	noResolve := ""
	for i := 2; i < n; i++ {
		switch u := strings.ToUpper(parts[i]); {
		case i == 2 && (u == "" && n == 3 || u == "DIRECT"):
		case (i == 2 && n == 3 || i == 3) && u == "NO-RESOLVE":
			noResolve = ",no-resolve"
		default:
			return "", fmt.Errorf("rule %q must target DIRECT, got %q", raw, parts[i])
		}
	}
	return strings.ToUpper(parts[0]) + "," + parts[1] + ",DIRECT" + noResolve, nil
}
