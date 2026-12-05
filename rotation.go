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
	mu        sync.Mutex
	layout    pool.Layout
	inventory pool.Layout
	nextID    int
	retiredAt map[string]time.Time

	persistMu sync.Mutex
	data      string
	tun       bool
	mixedPort int
	direct    pool.DirectRules
	upstream  pool.UpstreamProxy
	canary    time.Duration
	runtime   *reload.Runtime
	register  func(context.Context, string) (warp.Identity, error)
	probe     func(context.Context, C.Proxy) error
}

type slot struct {
	front string
	exit  string
}

type trackRotation struct {
	network string
	queue   []slot
	staged  []pool.Device
	cycleAt time.Time
	due     time.Time
	failed  int

	probeFailures int
	relocate      string
	rejected      []pool.Device
}

func rotationCanary() (time.Duration, error) {
	raw := getenv("WARP_ROTATE_CANARY", "15s")
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("WARP_ROTATE_CANARY must be a nonnegative duration, got %q", raw)
	}
	return d, nil
}

func waitRotation(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func rotationSlots(l pool.Layout, network string) []slot {
	group := l.Targets[network]
	fronts := l.FrontPools[group]
	exits := l.TrackExits(network)
	var pending []slot
	for _, exit := range exits {
		if l.Exits[exit] != group {
			pending = append(pending, slot{exit: exit})
		}
	}
	if len(pending) > 0 {
		return pending // Resume a committed partial rotation after restart.
	}
	if len(fronts) == 1 && len(exits) > 0 {
		pending = append(pending, slot{front: fronts[0], exit: exits[0]})
		exits = exits[1:]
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
	delays := [...]time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	return min(interval, delays[min(max(failures-1, 0), len(delays)-1)])
}

func drainTimeout(interval time.Duration) time.Duration {
	if interval <= 0 {
		return defaultDrainTimeout
	}
	return min(defaultDrainTimeout, max(time.Second, interval/2))
}

func (track *trackRotation) probeFailed(ctx context.Context, name string) {
	if ctx.Err() != nil {
		return
	}
	i := slices.IndexFunc(track.staged, func(device pool.Device) bool { return device.Name == name })
	device := track.staged[i]
	if !slices.ContainsFunc(track.rejected, func(d pool.Device) bool { return d.Server == device.Server && d.Port == device.Port }) {
		track.rejected = append(track.rejected, pool.Device{Network: device.Network, Server: device.Server, Port: device.Port})
	}
	track.probeFailures++
	switch {
	case track.probeFailures >= maxProbeFailures:
		track.staged = nil
		track.probeFailures = 0
		track.relocate = ""
	case track.probeFailures >= 2:
		track.relocate = name
	}
}

func (r *rotation) run(ctx context.Context, interval time.Duration) {
	var tracks []*trackRotation
	total := 0
	for _, network := range []string{pool.NetworkH2, pool.NetworkH3} {
		queue := rotationSlots(r.layout, network)
		if len(queue) > 0 {
			tracks = append(tracks, &trackRotation{network: network, queue: queue})
			fronts := len(r.layout.FrontPools[r.layout.Targets[network]])
			total += fronts + len(r.layout.TrackExits(network))
			if fronts == 1 {
				total--
			}
		}
	}
	spacing := slotSpacing(interval, total)
	now := time.Now()
	nextStart := now.Add(spacing)
	due := nextStart
	for _, track := range tracks {
		track.due, track.cycleAt = due, due
		due = due.Add(time.Duration(len(track.queue)) * spacing)
	}
	fmt.Fprintf(os.Stderr, "rotate every %s (slot spacing %s, canary %s)\n", interval, spacing, r.canary)
	for len(tracks) > 0 {
		track := tracks[0]
		for _, other := range tracks[1:] {
			if other.due.Before(track.due) {
				track = other
			}
		}
		if err := waitRotation(ctx, max(time.Until(track.due), time.Until(nextStart))); err != nil {
			return
		}
		start := time.Now()
		err := r.advance(ctx, track)
		nextStart = start.Add(spacing)
		if ctx.Err() != nil {
			return
		}
		track.due = start.Add(spacing)
		switch {
		case errors.Is(err, errDraining):
			track.due = time.Now().Add(min(spacing, defaultReapInterval))
			// Deferring a busy track does not consume a registration slot.
			nextStart = start
		case err != nil:
			track.failed++
			delay := retryDelay(interval, track.failed)
			track.due = time.Now().Add(delay)
			fmt.Fprintf(os.Stderr, "rotate %s: %v (retry in %s)\n", track.network, err, delay)
		default:
			track.failed = 0
			if len(track.queue) == 0 {
				if nextCycle := track.cycleAt.Add(interval); nextCycle.After(track.due) {
					track.due = nextCycle
				}
				track.cycleAt = track.due
			}
		}
	}
}

func (r *rotation) advance(ctx context.Context, track *trackRotation) error {
	r.mu.Lock()
	current := r.layout
	for _, device := range r.inventory.Devices {
		if device.Network != track.network {
			continue
		}
		retiredExit := device.Role == pool.RoleExit && current.Exits[device.Name] == ""
		retiredFront := device.Role == pool.RoleFront && len(track.queue) == 0 &&
			!slices.ContainsFunc(current.Devices, func(active pool.Device) bool { return active.Name == device.Name })
		if retiredExit || retiredFront {
			r.mu.Unlock()
			return errDraining
		}
	}
	if len(track.queue) == 0 {
		track.queue = rotationSlots(current, track.network)
	}
	if len(track.queue) == 0 {
		r.mu.Unlock()
		return nil
	}
	step := track.queue[0]
	if len(track.staged) == 0 {
		var roles []string
		if step.front != "" {
			roles = append(roles, pool.RoleFront)
		}
		if step.exit != "" {
			roles = append(roles, pool.RoleExit)
		}
		reserved, err := pool.ReserveSlot(r.inventory.Devices, track.network, r.nextID, roles, track.rejected...)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		track.staged = reserved
		r.nextID++
	}
	if track.relocate != "" {
		i := slices.IndexFunc(track.staged, func(d pool.Device) bool { return d.Name == track.relocate })
		used := append(slices.Clone(r.inventory.Devices), track.staged...)
		device := &track.staged[i]
		next, err := pool.ReserveSlot(used, track.network, device.Generation, []string{device.Role}, track.rejected...)
		if err == nil {
			device.Server, device.Port = next[0].Server, next[0].Port
		}
		track.relocate = ""
	}
	r.mu.Unlock()

	for i := range track.staged {
		device := &track.staged[i]
		if device.PrivateKey != "" {
			continue
		}
		if i > 0 {
			if err := waitRotation(ctx, 500*time.Millisecond); err != nil {
				return err
			}
		}
		id, err := r.register(ctx, device.Name)
		if err != nil {
			return fmt.Errorf("register %s: %w", device.Name, err)
		}
		if id.PrivateKey == "" || id.PublicKey == "" || id.IP == "" || id.IPv6 == "" {
			return fmt.Errorf("register %s: incomplete identity", device.Name)
		}
		device.PrivateKey, device.PublicKey, device.IP, device.IPv6 = id.PrivateKey, id.PublicKey, id.IP, id.IPv6
	}
	next := current.Clone()
	group := next.Targets[track.network]
	var candidate string
	for _, device := range track.staged {
		next.Devices = append(next.Devices, device)
		if device.Role == pool.RoleFront {
			members := slices.Clone(next.FrontPools[group])
			i := slices.Index(members, step.front)
			if i < 0 {
				return fmt.Errorf("front %s no longer occupies a slot in %s", step.front, group)
			}
			members[i] = device.Name
			group = pool.FrontGroupName(track.network, device.Generation)
			next.FrontPools[group] = members
			next.Targets[track.network] = group
		} else {
			candidate = device.Name
			delete(next.Exits, step.exit)
			next.Exits[candidate] = group
		}
	}
	next.Compact()
	raw, err := next.RenderYAML(pool.RenderOptions{TUN: r.tun, Direct: r.direct, MixedPort: r.mixedPort, Upstream: r.upstream})
	if err != nil {
		return err
	}
	staged, err := r.runtime.Stage(raw)
	if err != nil {
		return err
	}
	defer staged.Discard()
	for _, device := range track.staged {
		if err := r.probe(ctx, staged.Proxy(device.Name)); err != nil {
			track.probeFailed(ctx, device.Name)
			return fmt.Errorf("probe %s: %w", device.Name, err)
		}
	}
	if candidate != "" {
		healthy := 0
		for _, name := range current.ExitNames() {
			if name != step.exit && reload.VerifiedAlive(staged.Proxy(name)) {
				healthy++
			}
		}
		if healthy == 0 {
			fmt.Fprintf(os.Stderr, "rotate %s: retaining %s through canary without another verified healthy exit\n", track.network, step.exit)
		}
		undo, err := r.runtime.Overlap(staged, append(current.ExitNames(), candidate))
		if err != nil {
			return err
		}
		err = waitRotation(ctx, r.canary)
		if err == nil {
			err = r.probe(ctx, staged.Proxy(candidate))
		}
		undo()
		if err != nil {
			track.probeFailed(ctx, candidate)
			return fmt.Errorf("observe %s: %w", candidate, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	err = r.runtime.Publish(staged, next.ExitNames(), candidate != "")
	if err == nil {
		r.layout = next
		if candidate != "" {
			if r.retiredAt == nil {
				r.retiredAt = make(map[string]time.Time)
			}
			r.retiredAt[step.exit] = time.Now()
		}
		r.inventory.Devices = append(r.inventory.Devices, track.staged...)
		maps.Copy(r.inventory.Exits, next.Exits)
		maps.Copy(r.inventory.FrontPools, next.FrontPools)
		r.inventory.Targets = maps.Clone(next.Targets)
	}
	r.mu.Unlock()
	if err != nil {
		return err
	}
	track.queue = track.queue[1:]
	track.staged = nil
	track.probeFailures = 0
	track.rejected = nil
	r.persist()
	fmt.Fprintf(os.Stderr, "rotate %s: committed front %q exit %q\n", track.network, step.front, step.exit)
	return nil
}

func (r *rotation) persist() {
	r.persistMu.Lock()
	defer r.persistMu.Unlock()
	r.mu.Lock()
	layout := r.layout
	var draining []pool.Device
	for _, device := range r.inventory.Devices {
		if !slices.ContainsFunc(layout.Devices, func(active pool.Device) bool { return active.Name == device.Name }) {
			draining = append(draining, device)
		}
	}
	r.mu.Unlock()
	if err := pool.SaveLayout(r.data, layout, draining); err != nil {
		fmt.Fprintf(os.Stderr, "rotate: write live devices.json: %v\n", err)
		return
	}
	raw, err := layout.RenderYAML(pool.RenderOptions{TUN: r.tun, Direct: r.direct, MixedPort: r.mixedPort, Upstream: r.upstream})
	if err == nil {
		err = pool.WriteConfig(filepath.Join(r.data, "mihomo.yaml"), raw)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "rotate: write live mihomo.yaml: %v\n", err)
	}
}

func (r *rotation) reapLoop(ctx context.Context, interval time.Duration) {
	timeout := drainTimeout(interval)
	ticker := time.NewTicker(min(defaultReapInterval, max(time.Second, timeout/3)))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if r.reap(time.Now(), timeout) {
				r.persist()
			}
		}
	}
}

func (r *rotation) reap(now time.Time, timeout time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	var retiring, expired []string
	for name := range r.inventory.Exits {
		if _, active := r.layout.Exits[name]; !active {
			if retired := r.retiredAt[name]; !retired.IsZero() && now.Sub(retired) >= timeout {
				expired = append(expired, name)
			} else {
				retiring = append(retiring, name)
			}
		}
	}
	dropped := r.runtime.Reap(retiring, false)
	dropped = append(dropped, r.runtime.Reap(expired, true)...)
	for _, name := range dropped {
		delete(r.inventory.Exits, name)
		delete(r.retiredAt, name)
	}
	inUse := r.inventory.Clone()
	inUse.Compact()
	retiring = retiring[:0]
	for name := range r.inventory.FrontPools {
		if _, live := inUse.FrontPools[name]; !live {
			retiring = append(retiring, name)
		}
	}
	groups := r.runtime.Reap(retiring, false)
	for _, name := range groups {
		delete(r.inventory.FrontPools, name)
	}
	retiring = retiring[:0]
	for _, device := range r.inventory.Devices {
		if device.Role == pool.RoleFront && !slices.ContainsFunc(inUse.Devices, func(active pool.Device) bool { return active.Name == device.Name }) {
			retiring = append(retiring, device.Name)
		}
	}
	dropped = append(dropped, r.runtime.Reap(retiring, false)...)
	r.inventory.Devices = slices.DeleteFunc(r.inventory.Devices, func(device pool.Device) bool {
		return slices.Contains(dropped, device.Name)
	})
	return len(dropped)+len(groups) > 0
}
