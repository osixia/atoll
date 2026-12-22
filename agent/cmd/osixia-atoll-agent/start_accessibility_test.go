package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/input"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func TestStartAccessibilityLockOriginsAfterReload(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	imposed := &policy.Setting[bool]{Value: true, Imposed: true}
	if _, err := store.SetComputer(policy.Computer{StartScreenReader: imposed, StartHighContrast: imposed}); err != nil {
		t.Fatal(err)
	}
	anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
	path := filepath.Join(t.TempDir(), "input.json")
	// Both settings are imposed locally. Each revision overrides just one.
	for i, lock := range []struct{ field, key string }{
		{"startHighContrast", input.HighContrast},
		{"startScreenReader", input.ScreenReader},
	} {
		doc, err := json.Marshal(map[string]policy.Setting[bool]{lock.field: {Value: true}})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{
			Computer: anchor.Computer, Kind: policy.MDMComputer, Revision: uint64(i + 1),
			Locks: map[string]policy.Lock{lock.field: policy.LockAll}, Document: doc,
		}, testMDMKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			// Locked for everyone before, the administrator's value went
			// (ARCHITECTURE.md 8.2): given again here, now free.
			asked := store.Computer()
			if asked.StartHighContrast != nil {
				t.Fatalf("administrator's value back: %+v", asked.StartHighContrast)
			}
			asked.StartHighContrast = imposed
			if _, err := store.SetComputer(asked); err != nil {
				t.Fatal(err)
			}
		}
		store, err = policystore.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		call := withInput(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, input.Open(path), false, func(string) error { return nil }, store.ShownComputer)
		state := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		acc := state.GetInput().GetAccessibility()
		if !acc.GetScreenReader() || !acc.GetHighContrast() || !slices.Equal(acc.Imposed, []string{input.ScreenReader, input.HighContrast}) || !slices.Equal(acc.OrganizationImposed, []string{lock.key}) {
			t.Fatalf("MDM lock %s: %v", lock.field, state)
		}
		if i > 0 && acc.VoiceSpeed != 120 {
			t.Fatalf("speed after reload: %d", acc.VoiceSpeed)
		}
		set := func(reader, contrast bool) *agentv1.Response {
			return call(t.Context(), &agentv1.Request{
				Action: agentv1.Action_ACTION_SET_INPUT,
				Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{
					VoiceSpeed: 120, ScreenReader: reader, HighContrast: contrast,
				}},
			})
		}
		for _, key := range acc.Imposed {
			want := input.ErrImposed
			if key == lock.key {
				want = input.ErrImposedByOrganization
			}
			if got := set(key != input.ScreenReader, key != input.HighContrast); got.Error != want.Error() {
				t.Fatalf("%s: want %v, got %v", key, want, got)
			}
		}
		if got := set(true, true); got.Error != "" || got.GetInput().GetAccessibility().GetVoiceSpeed() != 120 {
			t.Fatal(got)
		}
	}
}
