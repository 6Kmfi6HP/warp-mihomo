package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"warp-mihomo/internal/pool"
	"warp-mihomo/internal/reload"
	"warp-mihomo/internal/warp"
)

const (
	defaultReapInterval = 15 * time.Second
	defaultDrainTimeout = 5 * time.Minute
	maxProbeFailures    = 4
)

var errDraining = errors.New("previous slot is still draining")

type rotation struct {
	mu, advanceMu, persistMu sync.Mutex
	layout, inventory        pool.Layout
	nextID                   int
	stateSeq, persistedSeq   uint64
	retiredAt                map[string]time.Time
	data                     string
	tun                      bool
	mixedPort                int
	direct                   pool.DirectRules
	upstream                 pool.UpstreamProxy
	canary, regGap           time.Duration
	runtime                  *reload.Runtime
	register                 func(context.Context, string) (warp.Identity, error)
	probe                    func(context.Context, C.Proxy) error
}

type slot struct{ front, exit string }
type trackRotation struct {
	network  string
	queue    []slot
	staged   []pool.Device
	rejected []pool.Device
	probeErr int
	relocate string
}

func rotationSlots(l pool.Layout, network string) []slot {
	group := l.Targets[network]
	fronts, exits := l.FrontPools[group], l.TrackExits(network)
	var pending []slot
	for _, exit := range exits {
		if l.Exits[exit] != group {
			pending = append(pending, slot{exit: exit})
		}
	}
	if len(pending) > 0 {
		return pending
	}
	if len(fronts) == 1 && len(exits) > 0 {
		pending, exits = append(pending, slot{front: fronts[0], exit: exits[0]}), exits[1:]
	} else {
		for _, front := range fronts {
			pending = append(pending, slot{front: front})
		}
	}
	for _, exit := range exits {
		pending = append(pending, slot{exit: exit})
	}
	return pending
}
func slotSpacing(interval time.Duration, slots int) time.Duration {
	return max(time.Nanosecond, interval/time.Duration(max(slots, 1)))
}
func retryDelay(interval time.Duration, failures int) time.Duration {
	steps := []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	return min(interval, steps[min(max(failures-1, 0), len(steps)-1)])
}
func drainTimeout(interval time.Duration) time.Duration {
	return min(defaultDrainTimeout, max(time.Second, interval/2))
}
func waitRotation(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	tm := time.NewTimer(delay)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C:
		return nil
	}
}
func (t *trackRotation) probeFailed(ctx context.Context, name string) {
	if ctx.Err() != nil {
		return
	}
	i := slices.IndexFunc(t.staged, func(d pool.Device) bool { return d.Name == name })
	if i < 0 {
		return
	}
	dev := t.staged[i]
	if !slices.ContainsFunc(t.rejected, func(d pool.Device) bool { return d.Server == dev.Server && d.Port == dev.Port }) {
		t.rejected = append(t.rejected, pool.Device{Network: dev.Network, Server: dev.Server, Port: dev.Port})
	}
	t.probeErr++
	if t.probeErr >= maxProbeFailures {
		t.staged, t.probeErr, t.relocate = nil, 0, ""
	} else if t.probeErr >= 2 {
		t.relocate = name
	}
}
func (r *rotation) renderOpts() pool.RenderOptions {
	return pool.RenderOptions{TUN: r.tun, Direct: r.direct, MixedPort: r.mixedPort, Upstream: r.upstream}
}
func (r *rotation) run(ctx context.Context, interval time.Duration) {
	var tracks []*trackRotation
	total := 0
	r.mu.Lock()
	for _, net := range []string{pool.NetworkH2, pool.NetworkH3} {
		if n := len(rotationSlots(r.layout, net)); n > 0 {
			tracks = append(tracks, &trackRotation{network: net})
			total += n
		}
	}
	r.mu.Unlock()
	if total == 0 {
		return
	}
	spacing := slotSpacing(interval, total)
	var wg sync.WaitGroup
	for _, tr := range tracks {
		wg.Add(1)
		go func(tr *trackRotation) {
			defer wg.Done()
			next, fails := time.Now().Add(spacing), 0
			for waitRotation(ctx, time.Until(next)) == nil {
				err := r.advance(ctx, tr)
				if ctx.Err() != nil {
					return
				}
				switch {
				case err == nil:
					fails, next = 0, time.Now().Add(spacing)
				case errors.Is(err, errDraining):
					next = time.Now().Add(min(defaultReapInterval, max(time.Second, drainTimeout(interval)/4)))
				default:
					fails++
					fmt.Fprintf(os.Stderr, "rotate %s: %v\n", tr.network, err)
					next = time.Now().Add(retryDelay(interval, fails))
				}
			}
		}(tr)
	}
	wg.Wait()
}
func (r *rotation) advance(ctx context.Context, tr *trackRotation) error {
	r.advanceMu.Lock()
	defer r.advanceMu.Unlock()
	r.mu.Lock()
	current := r.layout
	for _, d := range r.inventory.Devices {
		net := d.Network
		if net == "" {
			net = pool.NetworkH2
		}
		if net == tr.network && ((d.Role == pool.RoleExit && current.Exits[d.Name] == "") ||
			(d.Role == pool.RoleFront && len(tr.queue) == 0 && !slices.ContainsFunc(current.Devices, func(a pool.Device) bool { return a.Name == d.Name }))) {
			r.mu.Unlock()
			return errDraining
		}
	}
	if len(tr.queue) == 0 {
		tr.queue = rotationSlots(current, tr.network)
	}
	if len(tr.queue) == 0 {
		r.mu.Unlock()
		return nil
	}
	step := tr.queue[0]
	if len(tr.staged) == 0 {
		var roles []string
		if step.front != "" {
			roles = append(roles, pool.RoleFront)
		}
		if step.exit != "" {
			roles = append(roles, pool.RoleExit)
		}
		reserved, err := pool.ReserveSlot(r.inventory.Devices, tr.network, r.nextID, roles, tr.rejected...)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		tr.staged = reserved
		r.nextID++
	}
	if tr.relocate != "" {
		if i := slices.IndexFunc(tr.staged, func(d pool.Device) bool { return d.Name == tr.relocate }); i >= 0 {
			used := append(append(slices.Clone(r.inventory.Devices), tr.staged[:i]...), tr.staged[i+1:]...)
			if next, err := pool.ReserveSlot(used, tr.network, tr.staged[i].Generation, []string{tr.staged[i].Role}, tr.rejected...); err == nil {
				tr.staged[i].Server, tr.staged[i].Port = next[0].Server, next[0].Port
			}
		}
		tr.relocate = ""
	}
	opts := r.renderOpts()
	r.mu.Unlock()

	for i := range tr.staged {
		if d := &tr.staged[i]; d.PrivateKey == "" {
			if i > 0 {
				if err := waitRotation(ctx, r.regGap); err != nil {
					return err
				}
			}
			id, err := r.register(ctx, d.Name)
			if err != nil {
				return fmt.Errorf("register %s: %w", d.Name, err)
			}
			if id.PrivateKey == "" || id.PublicKey == "" || id.IP == "" || id.IPv6 == "" {
				return fmt.Errorf("register %s: incomplete identity", d.Name)
			}
			d.PrivateKey, d.PublicKey, d.IP, d.IPv6 = id.PrivateKey, id.PublicKey, id.IP, id.IPv6
		}
	}
	next := current.Clone()
	group, candidate := next.Targets[tr.network], ""
	for _, d := range tr.staged {
		next.Devices = append(next.Devices, d)
		if d.Role == pool.RoleFront {
			members := slices.Clone(next.FrontPools[group])
			i := slices.Index(members, step.front)
			if i < 0 {
				return fmt.Errorf("front %s no longer occupies a slot in %s", step.front, group)
			}
			members[i], group = d.Name, pool.FrontGroupName(tr.network, d.Generation)
			next.FrontPools[group], next.Targets[tr.network] = members, group
		} else {
			candidate = d.Name
			delete(next.Exits, step.exit)
			next.Exits[candidate] = group
		}
	}
	next.Compact()
	staged, err := r.runtime.StageLayout(next, opts)
	if err != nil {
		return err
	}
	defer staged.Discard()
	for _, d := range tr.staged {
		if err := r.probe(ctx, staged.Proxy(d.Name)); err != nil {
			tr.probeFailed(ctx, d.Name)
			return fmt.Errorf("probe %s: %w", d.Name, err)
		}
	}
	if candidate != "" {
		undo, err := r.runtime.Overlap(staged, append(current.ExitNames(), candidate))
		if err != nil {
			return err
		}
		if err = waitRotation(ctx, r.canary); err == nil {
			err = r.probe(ctx, staged.Proxy(candidate))
		}
		undo()
		if err != nil {
			tr.probeFailed(ctx, candidate)
			return fmt.Errorf("observe %s: %w", candidate, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	if err = r.runtime.Publish(staged, next.ExitNames(), candidate != ""); err == nil {
		r.layout = next
		now := time.Now()
		if r.retiredAt == nil {
			r.retiredAt = map[string]time.Time{}
		}
		if candidate != "" {
			r.retiredAt[step.exit] = now
		}
		if step.front != "" {
			r.retiredAt[step.front] = now
		}
		r.inventory.Devices = append(r.inventory.Devices, tr.staged...)
		maps.Copy(r.inventory.Exits, next.Exits)
		maps.Copy(r.inventory.FrontPools, next.FrontPools)
		r.inventory.Targets = maps.Clone(next.Targets)
		r.stateSeq++
	}
	r.mu.Unlock()
	if err != nil {
		return err
	}
	tr.queue, tr.staged, tr.probeErr, tr.rejected = tr.queue[1:], nil, 0, nil
	r.persist()
	fmt.Fprintf(os.Stderr, "rotate %s: committed front %q exit %q\n", tr.network, step.front, step.exit)
	return nil
}
func (r *rotation) persist() {
	r.mu.Lock()
	seq, l, opts := r.stateSeq, r.layout.Clone(), r.renderOpts()
	active := make(map[string]bool, len(l.Devices))
	for _, d := range l.Devices {
		active[d.Name] = true
	}
	var draining []pool.Device
	for _, d := range r.inventory.Devices {
		if !active[d.Name] {
			draining = append(draining, d)
		}
	}
	r.mu.Unlock()
	r.persistMu.Lock()
	defer r.persistMu.Unlock()
	if seq < r.persistedSeq {
		return
	}
	r.persistedSeq = seq
	if err := pool.SaveLayout(r.data, l, draining); err != nil {
		fmt.Fprintf(os.Stderr, "save layout: %v\n", err)
	}
	if raw, err := l.RenderYAML(opts); err == nil {
		if err := pool.WriteConfig(filepath.Join(r.data, "mihomo.yaml"), raw); err != nil {
			fmt.Fprintf(os.Stderr, "save config: %v\n", err)
		}
	}
}
func (r *rotation) reapLoop(ctx context.Context, interval time.Duration) {
	timeout := drainTimeout(interval)
	tm := time.NewTicker(min(defaultReapInterval, max(time.Second, timeout/3)))
	defer tm.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tm.C:
			if r.reap(now, timeout) {
				r.persist()
			}
		}
	}
}
func (r *rotation) reap(now time.Time, timeout time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.inventory.Devices) == len(r.layout.Devices) && len(r.inventory.Exits) == len(r.layout.Exits) && len(r.inventory.FrontPools) == len(r.layout.FrontPools) {
		return false
	}
	reapSplit := func(names []string) (dropped []string) {
		var idle, exp []string
		for _, n := range names {
			if at := r.retiredAt[n]; !at.IsZero() && now.Sub(at) >= timeout {
				exp = append(exp, n)
			} else {
				idle = append(idle, n)
			}
		}
		return append(r.runtime.Reap(idle, false), r.runtime.Reap(exp, true)...)
	}
	var oldExits, oldFronts, groups []string
	for name := range r.inventory.Exits {
		if r.layout.Exits[name] == "" {
			oldExits = append(oldExits, name)
		}
	}
	dropped := reapSplit(oldExits)
	for _, n := range dropped {
		delete(r.inventory.Exits, n)
	}
	live := map[string]bool{}
	for g, names := range r.inventory.FrontPools {
		if r.layout.FrontPools[g] == nil && !slices.ContainsFunc(slices.Collect(maps.Values(r.inventory.Exits)), func(v string) bool { return v == g }) {
			groups = append(groups, g)
		} else {
			for _, n := range names {
				live[n] = true
			}
		}
	}
	for _, d := range r.inventory.Devices {
		if d.Role == pool.RoleFront && !live[d.Name] {
			oldFronts = append(oldFronts, d.Name)
		}
	}
	dropped = append(append(dropped, r.runtime.Reap(groups, false)...), reapSplit(oldFronts)...)
	for _, g := range groups {
		if slices.Contains(dropped, g) {
			delete(r.inventory.FrontPools, g)
		}
	}
	for _, n := range dropped {
		delete(r.retiredAt, n)
	}
	if len(dropped) > 0 {
		r.inventory.Devices = slices.DeleteFunc(r.inventory.Devices, func(d pool.Device) bool { return slices.Contains(dropped, d.Name) })
		r.stateSeq++
	}
	return len(dropped) > 0
}
