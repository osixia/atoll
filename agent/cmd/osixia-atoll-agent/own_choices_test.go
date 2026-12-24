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

	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/personprefs"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// ownStore keeps the settings to clear in memory.
type ownStore struct {
	own      map[string][]string
	computer policy.Computer
}

func (s *ownStore) Computer() policy.Computer { return s.computer }

func (s *ownStore) OwnChoicesToClear(person string) []string { return slices.Clone(s.own[person]) }
func (s *ownStore) OwnChoicesCleared(person string, keys []string) error {
	s.own[person] = slices.DeleteFunc(s.own[person], func(k string) bool { return slices.Contains(keys, k) })
	if len(s.own[person]) == 0 {
		delete(s.own, person)
	}
	return nil
}

const ownPreferences = `{"chosen":["batteryPercentage","homeCards"],"batteryPercentage":true,"homeCards":"sober"}`

// noImport: no import waits for the person.
func noImport(string) bool { return false }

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
	if err := os.WriteFile(filepath.Join(where, personprefs.File), []byte(ownPreferences), 0o600); err != nil {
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
	p.clearOwn = ownChoicesClearer(store, nil, noImport)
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
	data, _ := os.ReadFile(filepath.Join(p.vaults, "p1", personprefs.File))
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
		p.clearOwn = ownChoicesClearer(store, nil, noImport)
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
		if data, _ := os.ReadFile(filepath.Join(p.vaults, "p1", personprefs.File)); string(data) != ownPreferences {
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
	clearOwnChoices(store, nil, "p1", where, os.Getuid(), failingFiles{d}, false)
	if !slices.Equal(store.own["p1"], []string{"batteryPercentage", "powerProfile"}) {
		t.Fatalf("list after the cut %v", store.own)
	}
	if data, _ := os.ReadFile(filepath.Join(where, personprefs.File)); string(data) != `{"chosen":["homeCards"],"homeCards":"sober"}` {
		t.Fatalf("preferences %s", data)
	}
	clearOwnChoices(store, nil, "p1", where, os.Getuid(), d, false)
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
	clearOwnChoices(store, nil, "p2", where, os.Getuid(), d, false)
	entries, _ := os.ReadDir(filepath.Join(where, personaldir.Name))
	if len(store.own) != 0 || len(entries) != 0 || journal.Len() != 0 {
		t.Fatalf("list %v, files %v, journal %q", store.own, entries, journal)
	}
}

// The way of lending chosen and docks kept, then locked for everyone, then
// free: at the opening both go, sealed so that the former files put back
// are refused, and the policy proposes again; the rules of the devices,
// always a floor the person only hardens, and the other choices stay.
func TestOwnLendChoiceCleared(t *testing.T) {
	if !policy.PolicySettingKey("lend") {
		t.Fatal("lend not a setting of the policy")
	}
	where := filepath.Join(t.TempDir(), "p1")
	if err := os.MkdirAll(where, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := personaldir.Open(where, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	root := t.TempDir()
	sealer, err := personaldir.OpenSealer(filepath.Join(root, "seal.key"), filepath.Join(root, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	free := policy.Policy{Lend: &policy.Setting[policy.Lend]{Value: policy.LendNever}}
	memory := usbvm.NewLendMemory(sealer.Seal(d, "p1"))
	if err := memory.SetPreference(free, policy.LendAlways); err != nil {
		t.Fatal(err)
	}
	if err := memory.Remember("abcd:1234:SERIAL01", "Station"); err != nil {
		t.Fatal(err)
	}
	if err := d.Write(deviceRulesFile, []byte("rules")); err != nil {
		t.Fatal(err)
	}
	if err := d.Write(fileSendingFile, []byte("sending")); err != nil {
		t.Fatal(err)
	}
	agentDir := filepath.Join(where, personaldir.Name)
	read := func(name string) string {
		data, _ := os.ReadFile(filepath.Join(agentDir, name))
		return string(data)
	}
	former, formerLends := read(usbvm.LendModeFile), read(usbvm.LendsFile)

	keys := []string{"allowedDevices", "bluetoothKindsOff", "deniedDevices", "lend", "usbKindsOff"}
	store := &ownStore{own: map[string][]string{"p1": keys}}
	journal := logged(t)
	clearOwnChoices(store, sealer, "p1", where, os.Getuid(), d, false)
	if len(store.own) != 0 {
		t.Fatalf("list kept %v", store.own)
	}
	memory.Reload(sealer.Seal(d, "p1"))
	if got := memory.Mode(free); got != policy.LendNever {
		t.Fatalf("choice back: %s", got)
	}
	if memory.Has("abcd:1234:SERIAL01") || len(memory.List()) != 0 {
		t.Fatalf("docks kept: %v", memory.List())
	}
	if read(deviceRulesFile) != "rules" || read(fileSendingFile) != "sending" {
		t.Fatal("other choices touched")
	}
	if line := journal.String(); !strings.Contains(line, "p1") || !strings.Contains(line, "[lend]") || strings.Contains(line, string(policy.LendAlways)) {
		t.Fatalf("journal %q", line)
	}

	// Again, nothing left to clear: nothing written, nothing said.
	journal.Reset()
	store.own["p1"] = []string{"lend"}
	clearOwnChoices(store, sealer, "p1", where, os.Getuid(), d, false)
	if len(store.own) != 0 || journal.Len() != 0 {
		t.Fatalf("list %v, journal %q", store.own, journal)
	}

	// The former files put back by the person: refused, no choice.
	if err := os.WriteFile(filepath.Join(agentDir, usbvm.LendModeFile), []byte(former), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, usbvm.LendsFile), []byte(formerLends), 0o600); err != nil {
		t.Fatal(err)
	}
	memory.Reload(sealer.Seal(d, "p1"))
	if got := memory.Mode(free); got != policy.LendNever {
		t.Fatalf("former choice put back: %s", got)
	}
	if memory.Has("abcd:1234:SERIAL01") {
		t.Fatal("former docks put back")
	}
}

// Without the seal, the way of lending is not cleared, and the list stays
// for the next opening.
func TestOwnLendChoiceWithoutSealer(t *testing.T) {
	where := filepath.Join(t.TempDir(), "p1")
	if err := os.MkdirAll(where, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := personaldir.Open(where, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Write(usbvm.LendModeFile, []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	store := &ownStore{own: map[string][]string{"p1": {"lend"}}}
	clearOwnChoices(store, nil, "p1", where, os.Getuid(), d, false)
	if !slices.Equal(store.own["p1"], []string{"lend"}) {
		t.Fatalf("list %v", store.own)
	}
}

// The pages of the captive portals closed by the person, then locked for
// everyone, then free: at the opening the choice goes, sealed so that the
// former file put back or removed is refused; no choice writes nothing.
func TestOwnPortalPagesCleared(t *testing.T) {
	if !policy.PolicySettingKey("portalPages") {
		t.Fatal("portalPages not a setting of the policy")
	}
	where := filepath.Join(t.TempDir(), "p1")
	if err := os.MkdirAll(where, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := personaldir.Open(where, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	root := t.TempDir()
	sealer, err := personaldir.OpenSealer(filepath.Join(root, "seal.key"), filepath.Join(root, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	store := &ownStore{own: map[string][]string{}}
	clear := func() {
		store.own["p1"] = []string{"portalPages"}
		clearOwnChoices(store, sealer, "p1", where, os.Getuid(), d, false)
		if len(store.own) != 0 {
			t.Fatalf("list kept %v", store.own)
		}
	}
	var rules policy.Policy
	var pages portalPages
	clear()
	if _, err := d.Read(pagesFile, 1<<10); !os.IsNotExist(err) {
		t.Fatalf("written without a choice: %v", err)
	}
	pages.reload(d, sealer, "p1")
	if err := pages.set(rules, false); err != nil {
		t.Fatal(err)
	}
	former, err := d.Read(pagesFile, 1<<10)
	if err != nil {
		t.Fatal(err)
	}
	// Another setting locked leaves it.
	store.own["p1"] = []string{"camera"}
	clearOwnChoices(store, sealer, "p1", where, os.Getuid(), d, false)
	pages.reload(d, sealer, "p1")
	if !pages.refused(rules) {
		t.Fatal("cleared by another setting")
	}
	clear()
	pages.reload(d, sealer, "p1")
	if pages.refused(rules) {
		t.Fatal("choice kept")
	}
	if err := d.Write(pagesFile, former); err != nil {
		t.Fatal(err)
	}
	pages.reload(d, sealer, "p1")
	if !pages.refused(rules) {
		t.Fatal("former file put back taken")
	}
	if err := d.Remove(pagesFile); err != nil {
		t.Fatal(err)
	}
	clear()
	pages.reload(d, sealer, "p1")
	if pages.refused(rules) {
		t.Fatal("a missing file not cleared")
	}
}

// An import whose settings are not in the space yet, prepared by
// osixia-atoll-agent or left to the interface: what is there goes, the list
// stays, and the choices the import brings go at the opening after it.
func TestOwnChoicesClearedAfterImport(t *testing.T) {
	p, state := ownSpace(t)
	where := filepath.Join(p.vaults, "p1")
	preferences := filepath.Join(where, personprefs.File)
	store := &ownStore{own: map[string][]string{"p1": {"batteryPercentage", "camera"}}}
	pending := true
	p.clearOwn = ownChoicesClearer(store, nil, func(person string) bool { return person == "p1" && pending })
	reopen := func() {
		*state = &agentv1.VaultState{Available: true, Exists: true}
		p.follow(context.Background())
		opening(p, state, agentv1.Action_ACTION_OPEN_VAULT)
	}
	waits := func(step string) {
		t.Helper()
		if !slices.Equal(store.own["p1"], []string{"batteryPercentage", "camera"}) {
			t.Fatalf("%s: list %v", step, store.own)
		}
	}
	reopen()
	waits("prepared by the agent")
	pending = false
	if err := os.MkdirAll(filepath.Join(where, portable.PackageName), 0o700); err != nil {
		t.Fatal(err)
	}
	reopen()
	waits("left to the interface")
	// The interface puts the files in their place, then the package goes.
	if err := os.WriteFile(preferences, []byte(ownPreferences), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(where, portable.PackageName)); err != nil {
		t.Fatal(err)
	}
	reopen()
	if data, _ := os.ReadFile(preferences); string(data) != `{"chosen":["homeCards"],"homeCards":"sober"}` || len(store.own) != 0 {
		t.Fatalf("imported choices kept: %s, list %v", data, store.own)
	}
}

// The fixed addresses the person entered go when the MDM forbids to enter
// any; those where it gives none stay when it only locks its own.
func TestOwnAddressesCleared(t *testing.T) {
	p, _ := ownSpace(t)
	where := filepath.Join(p.vaults, "p1")
	d, err := personaldir.Open(where, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	address := &netvmv1.Static{Address: "192.168.1.50/24"}
	raw, err := proto.Marshal(&netvmv1.Config{WifiEnabled: true, Wired: []*netvmv1.Wired{{Mac: "00:00:5e:00:53:10", Address: address}, {Mac: "00:00:5e:00:53:11", Address: address}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Write("wifi.pb", raw); err != nil {
		t.Fatal(err)
	}
	left := func() int {
		t.Helper()
		var c netvmv1.Config
		b, err := d.Read("wifi.pb", 1<<20)
		if err != nil || proto.Unmarshal(b, &c) != nil {
			t.Fatal(err)
		}
		return len(c.Wired)
	}
	store := &ownStore{own: map[string][]string{"p1": {policy.FixedAddressesLock}},
		computer: policy.Computer{FixedAddresses: &policy.Setting[[]policy.FixedAddress]{Value: []policy.FixedAddress{{Card: "00:00:5e:00:53:10", Address: "192.168.1.20", Mask: 24}}}}}
	// Cut before it is written: done again, whole, at the next opening.
	clearOwnChoices(store, nil, "p1", where, os.Getuid(), failingFiles{d}, false)
	if len(store.own["p1"]) != 1 || left() != 2 {
		t.Fatalf("after the cut: %v, %d", store.own, left())
	}
	clearOwnChoices(store, nil, "p1", where, os.Getuid(), d, false)
	if len(store.own) != 0 || left() != 1 {
		t.Fatalf("where one is given: %v, %d", store.own, left())
	}
	store.own["p1"] = []string{policy.LocalAddressesLock}
	clearOwnChoices(store, nil, "p1", where, os.Getuid(), d, false)
	if len(store.own) != 0 || left() != 0 {
		t.Fatalf("entry forbidden: %v, %d", store.own, left())
	}
}

// What the configuration gives reaches the rules of the network VM.
func TestAddressRules(t *testing.T) {
	given := &policy.Setting[[]policy.FixedAddress]{Imposed: true, Value: []policy.FixedAddress{{WiFi: "Maison", Address: "192.168.1.20", Mask: 24}}}
	r := addressRules(netvm.Rules{}, policy.Computer{FixedAddresses: given, LocalAddresses: &policy.Setting[bool]{}, Locked: map[string]policy.Lock{"localAddresses": policy.LockAll}})
	if len(r.Addresses) != 1 || r.Addresses[0].SSID != "Maison" || r.Addresses[0].Address != "192.168.1.20/24" || r.Addresses[0].Gateway != "192.168.1.1" || !r.Addresses[0].Imposed ||
		!r.NoOwnAddress || r.NoOwnAddressBy != policy.SetByOrganization {
		t.Fatalf("%+v", r)
	}
	if r := addressRules(netvm.Rules{}, policy.Computer{}); len(r.Addresses) != 0 || r.NoOwnAddress {
		t.Fatalf("without a setting: %+v", r)
	}
}
