// Package pool stores WARP identities and renders dual-track mihomo configs.
package pool

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"warp-mihomo/internal/warp"
)

const (
	RoleFront, RoleExit                        = "front", "exit"
	NetworkH2, NetworkH3                       = "h2", "h3"
	FrontName                                  = "warp-front"
	FrontH3PoolName, FrontH2PoolName, PoolName = "warp-front-h3-pool", "warp-front-h2-pool", "warp-pool"
)

var masquePorts = []int{4443, 8443, 500, 1701, 4500, 8095, 443}

type Spec struct{ FrontsH3, ExitsH3, FrontsH2, ExitsH2 int }
type Registrar func(name string) (warp.Identity, error)
type Device struct {
	Role, Network, Name, PrivateKey, PublicKey, IP, IPv6, Server string
	Generation, Port                                             int
}
type fileState struct {
	Devices          []Device `json:"devices"`
	ActiveGeneration *int     `json:"activeGeneration,omitempty"`
	Layout           *Layout  `json:"layout,omitempty"`
}
type Layout struct {
	Devices    []Device            `json:"-"`
	Targets    map[string]string   `json:"targets"`
	FrontPools map[string][]string `json:"frontPools"`
	Exits      map[string]string   `json:"exits"`
}

func Lock(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "devices.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("another warp-mihomo holds %s: %w", dir, err)
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
func (s Spec) validate() error {
	for _, t := range [2][2]int{{s.FrontsH3, s.ExitsH3}, {s.FrontsH2, s.ExitsH2}} {
		if t[0] < 0 || t[0] > 16 || t[1] < 0 || t[1] > 16 || (t[0] == 0) != (t[1] == 0) {
			return errors.New("track counts invalid")
		}
	}
	if 2*s.FrontsH3+s.ExitsH3+1 > 2*len(masquePorts) || s.ExitsH3+s.ExitsH2 == 0 {
		return errors.New("invalid protocol track budget")
	}
	return nil
}
func Ensure(dir string, spec Spec, reg Registrar) ([]Device, error) {
	l, gen, useLayout, err := ensure(dir, spec, reg, false)
	if err != nil || useLayout {
		return l.Devices, err
	}
	out := slices.Clone(l.Devices)
	slices.SortFunc(out, func(a, b Device) int {
		na, nb := deviceNetwork(a), deviceNetwork(b)
		return cmp.Or(cmp.Compare(b.Role, a.Role), cmp.Compare(nb, na),
			cmp.Compare(deviceRoleIndex(a.Name, a.Role, na, gen), deviceRoleIndex(b.Name, b.Role, nb, gen)), cmp.Compare(a.Name, b.Name))
	})
	return out, nil
}
func EnsureLayout(dir string, spec Spec, reg Registrar) (Layout, error) {
	l, _, _, err := ensure(dir, spec, reg, true)
	return l, err
}
func ensure(dir string, spec Spec, reg Registrar, asLayout bool) (l Layout, gen int, useLayout bool, err error) {
	if err = spec.validate(); err != nil {
		return
	}
	var st fileState
	if raw, rErr := os.ReadFile(filepath.Join(dir, "devices.json")); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
		return Layout{}, 0, false, fmt.Errorf("devices.json: %w", rErr)
	} else if len(raw) > 0 {
		if err = json.Unmarshal(raw, &st); err != nil {
			return Layout{}, 0, false, fmt.Errorf("devices.json: %w", err)
		}
		for i := range st.Devices {
			st.Devices[i].Network = deviceNetwork(st.Devices[i])
		}
	}
	if st.Layout != nil {
		l, useLayout, l.Devices = st.Layout.Clone(), true, st.Devices
		l.Compact()
		if err = validateLayout(l); err != nil {
			return Layout{}, 0, false, err
		}
		gen = l.NextGeneration()
	} else {
		if st.ActiveGeneration != nil {
			gen = *st.ActiveGeneration
		}
		l, useLayout = layoutFromDevices(slices.DeleteFunc(slices.Clone(st.Devices), func(d Device) bool { return d.Generation != gen }), gen), asLayout
	}
	dirty := len(l.Devices) != len(st.Devices)
	ep, err := newEndpointPool(l.Devices, gen)
	if err != nil {
		return Layout{}, 0, false, err
	}
	for _, tr := range [2]struct {
		net  string
		f, e int
	}{{NetworkH2, spec.FrontsH2, spec.ExitsH2}, {NetworkH3, spec.FrontsH3, spec.ExitsH3}} {
		fronts, exits := slices.Clone(l.FrontPools[l.Targets[tr.net]]), l.TrackExits(tr.net)
		if len(fronts) == tr.f && len(exits) == tr.e {
			continue
		}
		dirty = true
		g := l.Targets[tr.net]
		if g == "" || (st.Layout != nil && tr.f != len(fronts)) {
			g = FrontGroupName(tr.net, gen)
		}
		for i, exit := range exits {
			if i >= tr.e || tr.f == 0 {
				delete(l.Exits, exit)
			} else {
				l.Exits[exit] = g
			}
		}
		if tr.f == 0 {
			delete(l.Targets, tr.net)
			continue
		}
		l.Targets[tr.net], l.FrontPools[g] = g, fronts[:min(len(fronts), tr.f)]
		roles := append(slices.Repeat([]string{RoleFront}, max(0, tr.f-len(fronts))), slices.Repeat([]string{RoleExit}, max(0, tr.e-len(exits)))...)
		devs, allocErr := allocDevices(&ep, l.Devices, tr.net, gen, roles, reg)
		if allocErr != nil {
			if st.Layout == nil && (len(devs) > 0 || dirty) {
				_ = save(dir, fileState{Devices: append(l.Devices, devs...), ActiveGeneration: st.ActiveGeneration})
			}
			return Layout{}, 0, false, allocErr
		}
		l.Devices = append(l.Devices, devs...)
		for _, d := range devs {
			if d.Role == RoleFront {
				l.FrontPools[g] = append(l.FrontPools[g], d.Name)
			} else {
				l.Exits[d.Name] = g
			}
		}
	}
	l.Compact()
	if err = validateLayout(l); err != nil {
		return Layout{}, 0, false, err
	}
	if dirty {
		stOut := fileState{Devices: l.Devices, ActiveGeneration: st.ActiveGeneration}
		if useLayout {
			stOut.Layout = &l
		}
		err = save(dir, stOut)
	}
	return l, gen, useLayout, err
}
func layoutFromDevices(devices []Device, gen int) Layout {
	l := Layout{Devices: slices.Clone(devices), Targets: map[string]string{}, FrontPools: map[string][]string{}, Exits: map[string]string{}}
	for _, d := range devices {
		net := deviceNetwork(d)
		g := FrontGroupName(net, gen)
		if d.Role == RoleFront {
			l.Targets[net], l.FrontPools[g] = g, append(l.FrontPools[g], d.Name)
		} else {
			l.Exits[d.Name] = g
		}
	}
	return l
}

type endpointPool struct {
	h2Used   [4]uint64
	used     map[[2]int]bool
	h3Cnt    [3]int
	all, gen [7]int
}

func newEndpointPool(devices []Device, gen int) (endpointPool, error) {
	p := endpointPool{used: make(map[[2]int]bool, len(devices))}
	for _, d := range devices {
		host, ok := strings.CutPrefix(d.Server, "162.159.198.")
		oct, err := strconv.Atoi(host)
		net := deviceNetwork(d)
		if !ok || err != nil || strconv.Itoa(oct) != host || oct < 1 || oct > 254 || d.Port < 1 || d.Port > 65535 ||
			(net == NetworkH3 && oct > 2) || (net == NetworkH2 && oct >= 3 && p.h2Used[oct>>6]&(1<<(oct&63)) != 0) || p.used[[2]int{oct, d.Port}] {
			return p, fmt.Errorf("device %s invalid or duplicate endpoint %q:%d", d.Name, d.Server, d.Port)
		}
		p.used[[2]int{oct, d.Port}] = true
		if oct <= 2 {
			p.h3Cnt[oct]++
		} else if net == NetworkH2 {
			p.h2Used[oct>>6] |= 1 << (oct & 63)
		}
		if pi := slices.Index(masquePorts, d.Port); pi >= 0 {
			p.all[pi]++
			if d.Generation == gen {
				p.gen[pi]++
			}
		}
	}
	return p, nil
}
func pickH2FromMask(used *[4]uint64) (int, error) {
	free := [4]uint64{^used[0] &^ 7, ^used[1], ^used[2], ^used[3] &^ (uint64(1) << 63)}
	n := bits.OnesCount64(free[0]) + bits.OnesCount64(free[1]) + bits.OnesCount64(free[2]) + bits.OnesCount64(free[3])
	if n == 0 {
		return 0, errors.New("no free H2 WARP endpoint address")
	}
	k := rand.IntN(n)
	for wi, w := range free {
		if c := bits.OnesCount64(w); k < c {
			for ; k > 0; k-- {
				w &= w - 1
			}
			oct := wi*64 + bits.TrailingZeros64(w)
			used[wi] |= 1 << (oct & 63)
			return oct, nil
		} else {
			k -= c
		}
	}
	return 0, errors.New("no free H2 WARP endpoint address")
}
func pickH2Octet(used map[int]bool) (int, error) {
	for range 48 {
		if o := 3 + rand.IntN(252); !used[o] {
			if used != nil {
				used[o] = true
			}
			return o, nil
		}
	}
	var mask [4]uint64
	for o, u := range used {
		if u && o >= 3 && o <= 254 {
			mask[o>>6] |= 1 << (o & 63)
		}
	}
	oct, err := pickH2FromMask(&mask)
	if err == nil && used != nil {
		used[oct] = true
	}
	return oct, err
}
func (p *endpointPool) pickEndpoint(network string) (string, int, error) {
	oct, err := 1, error(nil)
	switch network {
	case NetworkH3:
		if min(p.h3Cnt[1], p.h3Cnt[2]) >= len(masquePorts) {
			return "", 0, errors.New("no free H3 WARP endpoint")
		} else if p.h3Cnt[2] < p.h3Cnt[1] {
			oct = 2
		}
	case NetworkH2:
		if oct, err = pickH2FromMask(&p.h2Used); err != nil {
			return "", 0, err
		}
	default:
		return "", 0, fmt.Errorf("unsupported network %q", network)
	}
	var cands [7]int
	nc, best := 0, math.MaxInt
	for i, port := range masquePorts {
		if !p.used[[2]int{oct, port}] {
			if score := p.gen[i]<<16 | p.all[i]; score < best {
				best, cands[0], nc = score, i, 1
			} else if score == best {
				cands[nc], nc = i, nc+1
			}
		}
	}
	pi := cands[rand.IntN(nc)]
	p.gen[pi], p.all[pi], p.used[[2]int{oct, masquePorts[pi]}] = p.gen[pi]+1, p.all[pi]+1, true
	if oct <= 2 {
		p.h3Cnt[oct]++
	}
	return "162.159.198." + strconv.Itoa(oct), masquePorts[pi], nil
}
func allocDevices(ep *endpointPool, used []Device, network string, gen int, roles []string, reg Registrar) ([]Device, error) {
	if len(roles) == 0 {
		return nil, nil
	}
	best, seen := map[string]int{}, make(map[string]bool, len(used)+len(roles))
	for _, d := range used {
		seen[d.Name] = true
		if deviceNetwork(d) == network {
			if n := deviceRoleIndex(d.Name, d.Role, network, gen); n != math.MaxInt {
				best[d.Role] = max(best[d.Role], n)
			}
		}
	}
	res := make([]Device, 0, len(roles))
	for _, role := range roles {
		server, port, err := ep.pickEndpoint(network)
		if err != nil {
			return nil, err
		}
		var name string
		for {
			best[role]++
			if name = "warp-" + role + "-" + network + genSuffix(gen) + "-" + strconv.Itoa(best[role]); !seen[name] {
				seen[name] = true
				break
			}
		}
		res = append(res, Device{Role: role, Network: network, Generation: gen, Name: name, Server: server, Port: port})
	}
	if reg == nil {
		return res, nil
	}
	for i := range res {
		id, err := reg(res[i].Name)
		if err == nil && (id.PrivateKey == "" || id.PublicKey == "" || id.IP == "" || id.IPv6 == "") {
			err = errors.New("returned empty field")
		}
		if err != nil {
			return res[:i], fmt.Errorf("enroll %s: %w", res[i].Name, err)
		}
		res[i].PrivateKey, res[i].PublicKey, res[i].IP, res[i].IPv6 = id.PrivateKey, id.PublicKey, id.IP, id.IPv6
	}
	return res, nil
}
func ReserveSlot(used []Device, network string, gen int, roles []string, avoid ...Device) ([]Device, error) {
	var lastErr error
	for start := 0; start <= len(avoid); start++ {
		pref := slices.Clone(used)
		for _, f := range avoid[start:] {
			if f.Network == "" {
				f.Network = network
			}
			if f.Server != "" && f.Port > 0 && !slices.ContainsFunc(pref, func(d Device) bool { return d.Server == f.Server && (network == NetworkH2 || d.Port == f.Port) }) {
				pref = append(pref, f)
			}
		}
		if ep, err := newEndpointPool(pref, gen); err != nil {
			lastErr = err
		} else if res, err := allocDevices(&ep, pref, network, gen, roles, nil); err != nil {
			lastErr = err
		} else {
			return res, nil
		}
	}
	return nil, lastErr
}
func deviceNetwork(d Device) string {
	if d.Network == "" {
		return NetworkH2
	}
	return d.Network
}
func genSuffix(gen int) string {
	if gen == 0 {
		return ""
	}
	return "-g" + strconv.Itoa(gen)
}
func FrontGroupName(network string, gen int) string {
	if network == NetworkH3 {
		return FrontH3PoolName + genSuffix(gen)
	}
	return FrontH2PoolName + genSuffix(gen)
}
func deviceRoleIndex(name, role, network string, gen int) int {
	for _, p := range []string{"warp-" + role + "-" + network + genSuffix(gen) + "-", "warp-" + role + genSuffix(gen) + "-"} {
		if s, ok := strings.CutPrefix(name, p); ok && (strings.Contains(p, "-"+network) || network == NetworkH2) {
			if n, err := strconv.Atoi(s); err == nil {
				return n
			}
		}
	}
	if network == NetworkH2 && role == RoleFront && name == FrontName+genSuffix(gen) {
		return 1
	}
	return math.MaxInt
}
func NewLayout(devices []Device) (Layout, error) {
	if len(devices) < 2 {
		return Layout{}, errors.New("yaml wants at least one front and one exit")
	}
	gen := devices[0].Generation
	for _, d := range devices {
		if d.Generation != gen || (d.Role != RoleFront && d.Role != RoleExit) {
			return Layout{}, fmt.Errorf("invalid device %s", d.Name)
		}
	}
	l := layoutFromDevices(devices, gen)
	return l, validateLayout(l)
}
func validYAMLIdent(s string) bool {
	return s != "" && s[0] != '-' && s[0] != '?' && !badControl(s) && s != PoolName && s != UpstreamProxyName && s != "DIRECT" && s != "REJECT" && s != "COMPATIBLE" &&
		!strings.ContainsFunc(s, func(r rune) bool { return r == ' ' || strings.ContainsRune(":#[]{},&*!|>'\"%@`\\", r) })
}
func validateLayout(l Layout) error {
	if len(l.Devices) == 0 || len(l.Exits) == 0 || len(l.Targets) == 0 {
		return errors.New("layout has no active devices or exits")
	}
	byName := make(map[string]Device, len(l.Devices))
	for _, d := range l.Devices {
		if net := deviceNetwork(d); !validYAMLIdent(d.Name) || (net != NetworkH2 && net != NetworkH3) || (d.Role != RoleFront && d.Role != RoleExit) || byName[d.Name].Name != "" {
			return fmt.Errorf("invalid or duplicate device %q", d.Name)
		}
		byName[d.Name] = d
	}
	groupNets := make(map[string]string, len(l.FrontPools))
	for g, members := range l.FrontPools {
		wantNet := ""
		if !validYAMLIdent(g) || len(members) == 0 {
			return fmt.Errorf("invalid front pool %q", g)
		}
		if strings.HasPrefix(g, FrontH3PoolName) {
			wantNet = NetworkH3
		} else if strings.HasPrefix(g, FrontH2PoolName) {
			wantNet = NetworkH2
		}
		for i, name := range members {
			d, ok := byName[name]
			if !ok || d.Role != RoleFront || (wantNet != "" && deviceNetwork(d) != wantNet) || slices.Contains(members[:i], name) {
				return fmt.Errorf("front pool %s invalid member %s", g, name)
			}
			wantNet = deviceNetwork(d)
		}
		groupNets[g] = wantNet
	}
	for net, g := range l.Targets {
		if groupNets[g] != net || len(l.TrackExits(net)) == 0 {
			return fmt.Errorf("target %s points to invalid group %s", net, g)
		}
	}
	for exit, g := range l.Exits {
		d, ok := byName[exit]
		if net := deviceNetwork(d); !ok || d.Role != RoleExit || len(l.FrontPools[g]) == 0 || net != groupNets[g] || groupNets[l.Targets[net]] != net {
			return fmt.Errorf("invalid exit %s via %s", exit, g)
		}
	}
	return nil
}
func (l Layout) Clone() Layout {
	fp := make(map[string][]string, len(l.FrontPools))
	for g, fronts := range l.FrontPools {
		fp[g] = slices.Clone(fronts)
	}
	t, e := maps.Clone(l.Targets), maps.Clone(l.Exits)
	if t == nil {
		t = map[string]string{}
	}
	if e == nil {
		e = map[string]string{}
	}
	return Layout{Devices: slices.Clone(l.Devices), Targets: t, FrontPools: fp, Exits: e}
}
func (l Layout) GroupNames() []string { return slices.Sorted(maps.Keys(l.FrontPools)) }
func (l Layout) ExitNames() []string  { return l.TrackExits("") }
func (l Layout) TrackExits(network string) []string {
	var names []string
	for _, d := range l.Devices {
		if _, ok := l.Exits[d.Name]; ok && (network == "" || deviceNetwork(d) == network) {
			names = append(names, d.Name)
		}
	}
	return names
}
func (l *Layout) Compact() {
	groups, devs := make(map[string]bool, len(l.Targets)+len(l.Exits)), make(map[string]bool, len(l.Devices))
	for _, g := range l.Targets {
		groups[g] = true
	}
	for _, g := range l.Exits {
		groups[g] = true
	}
	for g, names := range l.FrontPools {
		if !groups[g] {
			delete(l.FrontPools, g)
		} else {
			for _, n := range names {
				devs[n] = true
			}
		}
	}
	l.Devices = slices.DeleteFunc(l.Devices, func(d Device) bool { return l.Exits[d.Name] == "" && !devs[d.Name] })
}
func (l Layout) NextGeneration() int {
	last := 0
	for _, d := range l.Devices {
		last = max(last, d.Generation)
	}
	for g := range l.FrontPools {
		if _, v, ok := strings.Cut(g, "-g"); ok {
			val, _ := strconv.Atoi(v)
			last = max(last, val)
		}
	}
	return last + 1
}
func SaveLayout(dir string, l Layout, draining []Device) error {
	return save(dir, fileState{Devices: append(slices.Clone(l.Devices), draining...), Layout: &l})
}
func save(dir string, st fileState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteConfig(filepath.Join(dir, "devices.json"), append(raw, '\n'))
}
func WriteConfig(path string, raw []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Close()
	} else {
		_ = tmp.Close()
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}
