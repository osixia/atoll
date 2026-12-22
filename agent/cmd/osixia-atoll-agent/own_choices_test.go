package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/ownchoices"
	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// ownStore keeps the settings to clear in memory.
type ownStore struct{ own map[string][]string }

func (s *ownStore) OwnChoicesToClear(person string) []string { return slices.Clone(s.own[person]) }
func (s *ownStore) OwnChoicesCleared(person string, keys []string) error {
	s.own[person] = slices.DeleteFunc(s.own[person], func(k string) bool { return slices.Contains(keys, k) })
	if len(s.own[person]) == 0 {
		delete(s.own, person)
	}
	return nil
}

const ownPreferences = `{"chosen":["batteryPercentage","homeCards"],"batteryPercentage":true,"homeCards":"sober"}`

// ownSpace is a space of p1 with her choices: in the preferences of the
// interface, and in the folder of osixia-atoll-agent.
func ownSpace(t *testing.T) (*personalSpace, **agentv1.VaultState) {
	t.Helper()
	state := &agentv1.VaultState{Available: true, Exists: true}
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState { return state })
	p.vaults = filepath.Join(t.TempDir(), "spaces")
	where := filepath.Join(p.vaults, "p1")
	if err := os.MkdirAll(where, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(where, ownchoices.PreferencesName), []byte(ownPreferences), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := personaldir.Open(where, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	write := func(name string, m proto.Message) {
		data, _ := proto.Marshal(m)
		if err := d.Write(name, data); err != nil {
			t.Fatal(err)
		}
	}
	write(energyFile, &agentv1.EnergyChoices{Profile: "power-saver", OptimizeOnBattery: proto.Bool(false)})
	write(deviceAccessFile, &agentv1.DeviceAccess{CameraDisabled: true, CameraChosen: true, MicrophoneDisabled: true, MicrophoneChosen: true})
	write(lockDelaysFile, &agentv1.LockChoices{Delays: []*agentv1.LockChoices_Delay{{Name: "idleLock", Minutes: 5}, {Name: "idleLock", Public: true, Minutes: 1}}, PublicMode: "always"})
	write(fileSendingFile, &agentv1.FileSending{Enabled: true})
	return p, &state
}

// opening is a request that opens the vault of p1, as withVault would.
func opening(p *personalSpace, state **agentv1.VaultState, action agentv1.Action) *agentv1.Response {
	call := withPersonalSpace(func(context.Context, *agentv1.Request) *agentv1.Response {
		*state = &agentv1.VaultState{Available: true, Exists: true, Open: true}
		return &agentv1.Response{}
	}, p)
	return call(context.Background(), &agentv1.Request{Action: action})
}

func readOwnKept(t *testing.T, p *personalSpace, name string, m proto.Message) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(p.vaults, "p1", personaldir.Name, name))
	if os.IsNotExist(err) {
		return false
	}
	if err != nil || strict.Unmarshal(data, m) != nil {
		t.Fatal(err)
	}
	return true
}

func logged(t *testing.T) *bytes.Buffer {
	var b bytes.Buffer
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &b
}

// Chosen, then locked for everyone, then free: at the opening of her vault
// her choices of these settings go, before osixia-atoll-agent and the
// interface read them, said with the setting and the person, never the
// value; the other settings stay, and the list goes.
func TestOwnChoicesClearedAtOpening(t *testing.T) {
	journal := logged(t)
	p, state := ownSpace(t)
	store := &ownStore{own: map[string][]string{"p1": {"batteryPercentage", "camera", "fileSending", "idleLockPublic", "powerProfile", "publicPlace"}}}
	p.clearOwn = ownChoicesClearer(store)
	var reloaded bool
	p.reload = []func(personaldir.Files){func(f personaldir.Files) {
		var e agentv1.EnergyChoices
		data, _ := f.Read(energyFile, 256)
		reloaded = strict.Unmarshal(data, &e) == nil && e.Profile == ""
	}}
	opening(p, state, agentv1.Action_ACTION_OPEN_VAULT)
	if !reloaded {
		t.Fatalf("read before the clearing: %s", journal)
	}
	if len(store.own) != 0 {
		t.Fatalf("list kept %v", store.own)
	}
	data, _ := os.ReadFile(filepath.Join(p.vaults, "p1", ownchoices.PreferencesName))
	if string(data) != `{"chosen":["homeCards"],"homeCards":"sober"}` {
		t.Fatalf("preferences %s", data)
	}
	var e agentv1.EnergyChoices
	if !readOwnKept(t, p, energyFile, &e) || e.Profile != "" || e.OptimizeOnBattery == nil {
		t.Fatalf("energy %v", &e)
	}
	var a agentv1.DeviceAccess
	if !readOwnKept(t, p, deviceAccessFile, &a) || a.CameraDisabled || a.CameraChosen || !a.MicrophoneDisabled || !a.MicrophoneChosen {
		t.Fatalf("device access %v", &a)
	}
	var l agentv1.LockChoices
	if !readOwnKept(t, p, lockDelaysFile, &l) || len(l.Delays) != 1 || l.Delays[0].Public || l.PublicMode != "" {
		t.Fatalf("lock %v", &l)
	}
	if readOwnKept(t, p, fileSendingFile, &agentv1.FileSending{}) {
		t.Fatal("file sending kept")
	}
	line := journal.String()
	if !strings.Contains(line, "p1") || !strings.Contains(line, "[batteryPercentage camera fileSending idleLockPublic powerProfile publicPlace]") || strings.Contains(line, "power-saver") {
		t.Fatalf("journal %q", line)
	}
}

// A space an earlier osixia-atoll-agent left open, whose interface may hold
// the choices in memory, or a request that opens nothing, clears nothing:
// the list waits for the next opening.
func TestOwnChoicesOnlyAtOpening(t *testing.T) {
	for _, already := range []bool{true, false} {
		p, state := ownSpace(t)
		store := &ownStore{own: map[string][]string{"p1": {"batteryPercentage"}}}
		p.clearOwn = ownChoicesClearer(store)
		if already {
			*state = &agentv1.VaultState{Available: true, Exists: true, Open: true}
			p.follow(context.Background())
			opening(p, state, agentv1.Action_ACTION_OPEN_VAULT)
		} else {
			opening(p, state, agentv1.Action_ACTION_SNAPSHOT)
		}
		if !slices.Equal(store.own["p1"], []string{"batteryPercentage"}) {
			t.Fatalf("already %v: list %v", already, store.own)
		}
		if data, _ := os.ReadFile(filepath.Join(p.vaults, "p1", ownchoices.PreferencesName)); string(data) != ownPreferences {
			t.Fatalf("already %v: cleared %s", already, data)
		}
	}
}

// failingFiles refuse to write, as a cut in the middle of the clearing.
type failingFiles struct{ ownFiles }

func (failingFiles) Write(string, []byte) error { return errors.New("cut") }

// Cut in the middle: what is cleared stays so, the list stays, and the next
// opening ends it.
func TestOwnChoicesClearingResumed(t *testing.T) {
	p, _ := ownSpace(t)
	where := filepath.Join(p.vaults, "p1")
	d, err := personaldir.Open(where, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	store := &ownStore{own: map[string][]string{"p1": {"batteryPercentage", "powerProfile"}}}
	clearOwnChoices(store, "p1", where, os.Getuid(), failingFiles{d})
	if !slices.Equal(store.own["p1"], []string{"batteryPercentage", "powerProfile"}) {
		t.Fatalf("list after the cut %v", store.own)
	}
	if data, _ := os.ReadFile(filepath.Join(where, ownchoices.PreferencesName)); string(data) != `{"chosen":["homeCards"],"homeCards":"sober"}` {
		t.Fatalf("preferences %s", data)
	}
	clearOwnChoices(store, "p1", where, os.Getuid(), d)
	var e agentv1.EnergyChoices
	if len(store.own) != 0 || !readOwnKept(t, p, energyFile, &e) || e.Profile != "" {
		t.Fatalf("not resumed %v %v", store.own, &e)
	}
}

// A person without choices: nothing written, nothing said, the list gone.
func TestOwnChoicesNone(t *testing.T) {
	journal := logged(t)
	where := filepath.Join(t.TempDir(), "p2")
	if err := os.MkdirAll(where, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := personaldir.Open(where, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	store := &ownStore{own: map[string][]string{"p2": {"batteryPercentage", "camera", "fileSending", "idleLock"}}}
	clearOwnChoices(store, "p2", where, os.Getuid(), d)
	entries, _ := os.ReadDir(filepath.Join(where, personaldir.Name))
	if len(store.own) != 0 || len(entries) != 0 || journal.Len() != 0 {
		t.Fatalf("list %v, files %v, journal %q", store.own, entries, journal)
	}
}
