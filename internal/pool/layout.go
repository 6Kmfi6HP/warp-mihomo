package pool

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Layout records the active exits, their immutable front pools, and the front
// pool each track will use for its next exit. Older front pools can serve live
// exits while a track rolls forward.
type Layout struct {
	Devices    []Device            `json:"-"`
	Targets    map[string]string   `json:"targets"`
	FrontPools map[string][]string `json:"frontPools"`
	Exits      map[string]string   `json:"exits"`
}

func NewLayout(devices []Device) (Layout, error) {
	plan, err := SplitPlan(devices)
	if err != nil {
		return Layout{}, err
	}
	layout := Layout{
		Devices: slices.Clone(devices), Targets: make(map[string]string),
		FrontPools: make(map[string][]string), Exits: make(map[string]string),
	}
	for _, front := range plan.Fronts() {
		network := deviceNetwork(front)
		group := FrontGroupName(network, plan.Gen)
		layout.Targets[network] = group
		layout.FrontPools[group] = append(layout.FrontPools[group], front.Name)
	}
	for _, exit := range plan.Exits() {
		layout.Exits[exit.Name] = layout.Targets[deviceNetwork(exit)]
	}
	return layout, nil
}

func (l Layout) Clone() Layout {
	frontPools := maps.Clone(l.FrontPools)
	for group, fronts := range frontPools {
		frontPools[group] = slices.Clone(fronts)
	}
	return Layout{
		Devices: slices.Clone(l.Devices), Targets: maps.Clone(l.Targets),
		FrontPools: frontPools, Exits: maps.Clone(l.Exits),
	}
}

func (l Layout) GroupNames() []string {
	return slices.Sorted(maps.Keys(l.FrontPools))
}

func (l Layout) ExitNames() []string {
	var names []string
	for _, device := range l.Devices {
		if _, ok := l.Exits[device.Name]; ok {
			names = append(names, device.Name)
		}
	}
	return names
}

func (l Layout) TrackExits(network string) []string {
	var names []string
	for _, device := range l.Devices {
		if _, ok := l.Exits[device.Name]; ok && deviceNetwork(device) == network {
			names = append(names, device.Name)
		}
	}
	return names
}

// Compact retains the devices and groups referenced by this layout.
func (l *Layout) Compact() {
	groups := make(map[string]bool)
	for _, group := range l.Targets {
		groups[group] = true
	}
	for _, group := range l.Exits {
		groups[group] = true
	}
	devices := make(map[string]bool)
	for group, names := range l.FrontPools {
		if !groups[group] {
			delete(l.FrontPools, group)
			continue
		}
		for _, name := range names {
			devices[name] = true
		}
	}
	l.Devices = slices.DeleteFunc(l.Devices, func(device Device) bool {
		_, exit := l.Exits[device.Name]
		return !exit && !devices[device.Name]
	})
}

// EnsureLayout reuses legacy identities and reloads committed partial rotations.
func EnsureLayout(dir string, spec Spec, reg Registrar) (Layout, error) {
	if err := spec.validate(); err != nil {
		return Layout{}, err
	}
	state, err := load(dir)
	if err != nil {
		return Layout{}, err
	}
	if state.Layout != nil {
		return ensureLayout(dir, state, spec, reg)
	}
	devices, err := Ensure(dir, spec, reg)
	if err != nil {
		return Layout{}, err
	}
	return NewLayout(devices)
}

func ensureLayout(dir string, state fileState, spec Spec, reg Registrar) (Layout, error) {
	l := state.Layout.Clone()
	l.Devices = state.Devices
	l.Compact()
	dirty := len(l.Devices) != len(state.Devices)
	// Compact edits its own storage. Compare against the original decoded count
	// to remove retired credentials even when the configured counts are unchanged.
	byName := make(map[string]Device)
	for _, device := range l.Devices {
		byName[device.Name] = device
	}
	for _, group := range l.GroupNames() {
		if len(l.FrontPools[group]) == 0 {
			return Layout{}, fmt.Errorf("empty front pool %s", group)
		}
		for _, name := range l.FrontPools[group] {
			if byName[name].Role != RoleFront {
				return Layout{}, fmt.Errorf("front pool %s references missing front %s", group, name)
			}
		}
	}
	for exit, group := range l.Exits {
		if byName[exit].Role != RoleExit || len(l.FrontPools[group]) == 0 {
			return Layout{}, fmt.Errorf("invalid exit %s via %s", exit, group)
		}
	}
	next := l.NextGeneration()
	for _, track := range []struct {
		network string
		fronts  int
		exits   int
	}{
		{NetworkH2, spec.FrontsH2, spec.ExitsH2},
		{NetworkH3, spec.FrontsH3, spec.ExitsH3},
	} {
		fronts := slices.Clone(l.FrontPools[l.Targets[track.network]])
		exits := l.TrackExits(track.network)
		if len(fronts) == track.fronts && len(exits) == track.exits {
			continue
		}
		dirty = true
		for _, exit := range exits[min(len(exits), track.exits):] {
			delete(l.Exits, exit)
		}
		if track.fronts == 0 {
			delete(l.Targets, track.network)
			l.Compact()
			continue
		}
		group := l.Targets[track.network]
		if track.fronts != len(fronts) {
			group = FrontGroupName(track.network, next)
			l.Targets[track.network] = group
			fronts = fronts[:min(len(fronts), track.fronts)]
			l.FrontPools[group] = fronts
			for _, exit := range exits[:min(len(exits), track.exits)] {
				l.Exits[exit] = group
			}
			l.Compact()
			for len(fronts) < track.fronts {
				dev, err := enrollLayoutDevice(l.Devices, track.network, RoleFront, next, reg)
				if err != nil {
					return Layout{}, err
				}
				fronts = append(fronts, dev.Name)
				l.FrontPools[group] = fronts
				l.Devices = append(l.Devices, dev)
			}
		}
		for range max(0, track.exits-len(exits)) {
			dev, err := enrollLayoutDevice(l.Devices, track.network, RoleExit, next, reg)
			if err != nil {
				return Layout{}, err
			}
			l.Devices = append(l.Devices, dev)
			l.Exits[dev.Name] = group
		}
		l.Compact()
	}
	if dirty {
		if err := SaveLayout(dir, l, nil); err != nil {
			return Layout{}, err
		}
	}
	return l, nil
}

func enrollLayoutDevice(used []Device, network, role string, gen int, reg Registrar) (Device, error) {
	endpoints, err := newEndpointPool(used, gen)
	if err != nil {
		return Device{}, err
	}
	name := nextRoleName(used, gen, role, network)
	server, port, err := endpoints.pickEndpoint(network)
	if err != nil {
		return Device{}, err
	}
	id, err := reg(name)
	if err != nil {
		return Device{}, fmt.Errorf("enroll %s: %w", name, err)
	}
	return buildDevice(role, network, name, gen, id, server, port)
}

// ReserveSlot allocates the entire step before sending any registration request.
// The returned credentials are filled in by the caller as enrollment succeeds.
func ReserveSlot(used []Device, network string, gen int, roles []string, avoid ...Device) ([]Device, error) {
	if len(avoid) > 0 {
		preferred := slices.Clone(used)
		for _, failed := range avoid {
			if !slices.ContainsFunc(preferred, func(d Device) bool {
				return d.Server == failed.Server && (network == NetworkH2 || d.Port == failed.Port)
			}) {
				preferred = append(preferred, failed)
			}
		}
		if reserved, err := reserveSlot(preferred, network, gen, roles); err == nil {
			return reserved, nil
		}
	}
	return reserveSlot(used, network, gen, roles)
}

func reserveSlot(used []Device, network string, gen int, roles []string) ([]Device, error) {
	endpoints, err := newEndpointPool(used, gen)
	if err != nil {
		return nil, err
	}
	var reserved []Device
	for _, role := range roles {
		server, port, err := endpoints.pickEndpoint(network)
		if err != nil {
			return nil, err
		}
		reserved = append(reserved, Device{
			Role: role, Network: network, Generation: gen,
			Name: nextRoleName(used, gen, role, network), Server: server, Port: port,
		})
	}
	return reserved, nil
}

func (l Layout) NextGeneration() int {
	last := maxGeneration(l.Devices)
	for group := range l.FrontPools {
		_, version, ok := strings.Cut(group, "-g")
		if ok {
			value, _ := strconv.Atoi(version)
			last = max(last, value)
		}
	}
	return last + 1
}

// SaveLayout keeps draining credentials reserved on disk but marks only the
// live topology as active. Restart drops the inventory outside that topology.
func SaveLayout(dir string, layout Layout, draining []Device) error {
	devices := append(slices.Clone(layout.Devices), draining...)
	return save(dir, fileState{Devices: devices, Layout: &layout})
}
