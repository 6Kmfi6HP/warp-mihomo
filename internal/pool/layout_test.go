package pool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"warp-mihomo/internal/warp"
)

func TestLayoutCloneCopiesFrontMembers(t *testing.T) {
	original := Layout{FrontPools: map[string][]string{"group": {"front"}}}
	copy := original.Clone()
	copy.FrontPools["group"][0] = "new-front"
	if original.FrontPools["group"][0] != "front" {
		t.Fatal("cloning shared a front pool's backing array")
	}
}

func TestEnsureLayoutRebindsExitsWhenFrontCountChanges(t *testing.T) {
	dir := t.TempDir()
	fronts := []Device{
		mustDevice(t, RoleFront, NetworkH3, "front-1", "162.159.198.1", 4443),
		mustDevice(t, RoleFront, NetworkH3, "front-2", "162.159.198.2", 8443),
	}
	exit := mustDevice(t, RoleExit, NetworkH3, "exit", "162.159.198.1", 500)
	layout, err := NewLayout(append(fronts, exit))
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveLayout(dir, layout, nil); err != nil {
		t.Fatal(err)
	}
	reg := func(string) (warp.Identity, error) {
		t.Fatal("shrinking should reuse existing credentials")
		return warp.Identity{}, nil
	}
	spec := Spec{FrontsH3: 1, ExitsH3: 1}
	for range 2 {
		got, err := EnsureLayout(dir, spec, reg)
		if err != nil {
			t.Fatal(err)
		}
		group := got.Targets[NetworkH3]
		if got.Exits[exit.Name] != group || len(got.FrontPools) != 1 ||
			!slices.Equal(got.FrontPools[group], []string{fronts[0].Name}) || len(got.Devices) != 2 {
			t.Fatalf("shrink retained obsolete front dependencies: groups=%v exits=%v", got.FrontPools, got.Exits)
		}
	}
}

func TestEnsureLayoutMigratesV041AndRestoresPartialRotation(t *testing.T) {
	dir := t.TempDir()
	oldFront := mustDevice(t, RoleFront, NetworkH2, "warp-front-h2-g3-1", "162.159.198.10", 4443)
	oldExit := mustDevice(t, RoleExit, NetworkH2, "warp-exit-h2-g3-1", "162.159.198.11", 8443)
	oldFront.Generation, oldExit.Generation = 3, 3
	uncommitted := mustDevice(t, RoleFront, NetworkH2, "warp-front-h2-g4-1", "162.159.198.12", 500)
	uncommitted.Generation = 4
	gen := 3
	if err := save(dir, fileState{Devices: []Device{oldFront, oldExit, uncommitted}, ActiveGeneration: &gen}); err != nil {
		t.Fatal(err)
	}
	spec := Spec{FrontsH2: 1, ExitsH2: 1}
	reg := func(string) (warp.Identity, error) {
		t.Fatal("restart unexpectedly registered a device")
		return warp.Identity{}, nil
	}
	layout, err := EnsureLayout(dir, spec, reg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(layout.Devices, []Device{oldFront, oldExit}) {
		t.Fatalf("migration changed active devices: %v", layout.ExitNames())
	}
	newGroup := FrontGroupName(NetworkH2, 7)
	replacement := mustDevice(t, RoleFront, NetworkH2, "warp-front-h2-g7-1", "162.159.198.13", 1701)
	replacement.Generation = 7
	layout.Devices = append(layout.Devices, replacement)
	layout.FrontPools[newGroup] = []string{replacement.Name}
	layout.Targets[NetworkH2] = newGroup
	if err := SaveLayout(dir, layout, []Device{uncommitted}); err != nil {
		t.Fatal(err)
	}
	got, err := EnsureLayout(dir, spec, reg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Exits[oldExit.Name] != FrontGroupName(NetworkH2, 3) || got.Targets[NetworkH2] != newGroup {
		t.Fatalf("restart lost old exit front dependency: %v, %v", got.Exits, got.Targets)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state fileState
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Devices) != 3 {
		t.Fatalf("restart retained %d devices, want 3", len(state.Devices))
	}
}
