package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/input"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// A key made for the tests alone, from a fixed seed: the MDM of the tests.
var testMDMKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("t", ed25519.SeedSize)))

// installTestMDM gives store the documents of an MDM signed by the key of
// the tests: the computer locks the export and the screen reader of the
// start for everyone, the import for the person; person, the USB for
// everyone and the camera for the person.
func installTestMDM(t *testing.T, store *policystore.Store, person string) {
	t.Helper()
	anchor := policy.MDMAnchor{Key: testMDMKey.Public().(ed25519.PublicKey), Computer: "poste-01"}
	sign := func(kind, who string, locks map[string]policy.Lock, document any) []byte {
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: kind, Person: who, Revision: 1, Locks: locks, Document: data}, testMDMKey)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	off := &policy.Setting[policy.Permission]{Value: false}
	if _, err := store.InstallMDM(anchor, [][]byte{
		sign(policy.MDMComputer, "", map[string]policy.Lock{"export": policy.LockAll, "import": policy.LockPerson, "startScreenReader": policy.LockAll},
			policy.Computer{Export: &policy.Setting[bool]{Value: false}, Import: &policy.Setting[bool]{Value: false}, StartScreenReader: &policy.Setting[bool]{Value: true}}),
		sign(policy.MDMPerson, person, map[string]policy.Lock{"usb": policy.LockAll, "camera": policy.LockPerson}, policy.Policy{USB: off, Camera: off}),
	}); err != nil {
		t.Fatal(err)
	}
}

// In the administrator mode, through the local API: what the MDM locks for
// everyone is refused, said « par votre organisation »; what it locks for
// the person is lifted; the documents read say what it locks.
func TestMDMLocksThroughTheAPI(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	installTestMDM(t, store, "1000")
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	read := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY})
	var shownComputer policy.Computer
	var shownPolicy policy.Policy
	if err := json.Unmarshal(read.Computer, &shownComputer); err != nil || shownComputer.Locked["export"] != policy.LockAll || shownComputer.Locked["import"] != policy.LockPerson {
		t.Fatalf("computer shown %s: %v", read.Computer, err)
	}
	if err := json.Unmarshal(read.Policy, &shownPolicy); err != nil || shownPolicy.Locked["usb"] != policy.LockAll || shownPolicy.USB == nil || !shownPolicy.USB.Imposed {
		t.Fatalf("policy shown %s: %v", read.Policy, err)
	}
	// Written back as read: nothing refused.
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: read.Computer}); r.Error != "" {
		t.Fatalf("computer as read: %s", r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: read.Policy}); r.Error != "" {
		t.Fatalf("policy as read: %s", r.Error)
	}
	changed := shownComputer
	changed.Export = &policy.Setting[bool]{Value: true}
	data, _ := json.Marshal(changed)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: data}); !strings.Contains(r.Error, policy.SetByOrganization) {
		t.Fatalf("export locked for everyone: %q", r.Error)
	}
	changed = shownComputer
	changed.Import = &policy.Setting[bool]{Value: true}
	data, _ = json.Marshal(changed)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: data}); r.Error != "" || !store.Computer().ImportAllowed() {
		t.Fatalf("import lifted: %q", r.Error)
	}
	asked := shownPolicy
	asked.USB = &policy.Setting[policy.Permission]{Value: true}
	data, _ = json.Marshal(asked)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: data}); !strings.Contains(r.Error, policy.SetByOrganization) {
		t.Fatalf("usb locked for everyone: %q", r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION, Organization: []byte(`{"name":"Maison"}`)}); !strings.Contains(r.Error, policy.SetByOrganization) {
		t.Fatalf("organisation under an MDM: %q", r.Error)
	}
}

// On the window of the start, what the MDM locks is refused, said so.
func TestMDMLocksAtTheStart(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	installTestMDM(t, store, "1000")
	snapshot := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	call := withInput(snapshot, input.Open(filepath.Join(t.TempDir(), "input.json")), false, func(string) error { return nil }, store.ShownComputer)
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{ScreenReader: false, VoiceSpeed: 100}}})
	if r.Error != input.ErrImposedByOrganization.Error() || !r.Input.GetAccessibility().ScreenReader {
		t.Fatalf("screen reader locked: %q", r.Error)
	}
}

// The export the MDM forbids is refused, said so; the import it locks for
// the person, too.
func TestMDMTransferRefusals(t *testing.T) {
	key := fakeKey{}
	tr, store := computer(t, key)
	installTestMDM(t, store, tr.person())
	selection := &agentv1.TransferSelection{Purpose: "model", Computer: true}
	if _, _, err := tr.export(&agentv1.Request{UsbDevice: "1-2", Transfer: selection}); !errors.Is(err, errExportForbidden) || err.Error() != "L’export est interdit par votre organisation." || len(key) != 0 {
		t.Fatalf("export: %v", err)
	}
	file := &agentv1.UsbFile{BusId: "1-2", Path: "dossier/" + "manifest"}
	if _, _, _, _, err := tr.importArchive(context.Background(), &agentv1.Request{UsbFile: file}); !errors.Is(err, errImportForbidden) || !strings.Contains(err.Error(), policy.SetByOrganization) {
		t.Fatalf("import: %v", err)
	}
}

// The initial image of an islet the MDM gives is its own: consuming it
// after the first creation neither fails nor copies the MDM's islets into
// the policy of the administrator, whatever its lock.
func TestMDMInitialImagesNotCopied(t *testing.T) {
	print := strings.Repeat("ab", 32)
	for _, lock := range []policy.Lock{policy.LockAll, policy.LockPerson} {
		dir := t.TempDir()
		store, err := policystore.Open(filepath.Join(dir, "policy"))
		if err != nil {
			t.Fatal(err)
		}
		anchor := policy.MDMAnchor{Key: testMDMKey.Public().(ed25519.PublicKey), Computer: "poste-01"}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMPerson, Person: "p1", Revision: 1, Locks: map[string]policy.Lock{"islets": lock},
			Document: []byte(`{"islets":{"travail":{"image":"osixia/debian","initialImage":"` + print + `"}}}`)}, testMDMKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.InstallMDM(anchor, [][]byte{raw}); err != nil {
			t.Fatal(err)
		}
		entries, err := envlist.Open(filepath.Join(dir, "environments.json"), nil)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := entries.Add(envlist.Identity{Publisher: "osixia", Islet: "debian", Image: print, Version: "1", Person: "p1", Instance: "travail"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := consumeInitialSettings(store, entries, func() string { return "p1" }, nil)([]string{entry.ID}); err != nil {
			t.Fatalf("%s: %v", lock, err)
		}
		if shown := store.ShownPolicy("p1"); shown.Locked["islets"] != lock || shown.Islets["travail"].InitialImage != print {
			t.Fatalf("%s: islets of the MDM changed or copied: %+v", lock, shown)
		}
	}
}

// A network of the policy that the MDM locks for everyone is refused
// before anything is given back to this computer.
func TestMDMReleaseRefusedFirst(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	anchor := policy.MDMAnchor{Key: testMDMKey.Public().(ed25519.PublicKey), Computer: "poste-01"}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMPerson, Person: "1000", Revision: 1,
		Locks: map[string]policy.Lock{"vpns": policy.LockAll, "wifiNetworks": policy.LockAll}, Document: []byte(`{}`)}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(anchor, [][]byte{raw}); err != nil {
		t.Fatal(err)
	}
	vpns := &recordingVPNs{}
	if _, err := releaseNetwork(store, "1000", nil, vpns, &agentv1.Request{Place: &agentv1.Place{Id: "place-1"}}); !errors.Is(err, policy.ErrLockedByOrganization) || vpns.released {
		t.Fatalf("private network: %v, released %v", err, vpns.released)
	}
	if _, err := releaseNetwork(store, "1000", nil, vpns, &agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Maison")}}); !errors.Is(err, policy.ErrLockedByOrganization) {
		t.Fatalf("Wi-Fi: %v", err)
	}
}

type recordingVPNs struct{ released bool }

func (v *recordingVPNs) Adopt(string, func(policy.OrgVPN) (string, error)) error { return nil }
func (v *recordingVPNs) Release(string, func(string) error) error {
	v.released = true
	return nil
}
func (v *recordingVPNs) GivenKey(string) string { return "" }

// In the administrator mode, over what the MDM locks for the person: what
// the administrator imposes wins, said his; what he leaves free is the
// person's, no lock held (ARCHITECTURE.md 8.2).
func TestMDMPersonLockLiftedByAdministrator(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	installTestMDM(t, store, "1000")
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	shown := func() policy.Policy {
		var p policy.Policy
		if err := json.Unmarshal(call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}).Policy, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	set := func(p policy.Policy) string {
		data, _ := json.Marshal(p)
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: data}).Error
	}
	p := shown()
	if p.Locked["camera"] != policy.LockPerson || p.Camera == nil || !p.Camera.Imposed || bool(p.Camera.Value) {
		t.Fatalf("camera of the MDM: %+v %v", p.Camera, p.Locked)
	}
	// Imposed otherwise by the administrator: his value, his lock.
	p.Camera = &policy.Setting[policy.Permission]{Value: true, Imposed: true}
	if e := set(p); e != "" {
		t.Fatalf("imposed by the administrator: %s", e)
	}
	if p = shown(); p.Locked["camera"] != "" || !p.Camera.Imposed || !bool(p.Camera.Value) || policy.SetBy(p.Locked, "camera") != policy.SetByAdministrator {
		t.Fatalf("administrator over the MDM: %+v %v", p.Camera, p.Locked)
	}
	// Left free: the person's.
	p.Camera = nil
	if e := set(p); e != "" {
		t.Fatalf("free: %s", e)
	}
	if p = shown(); p.Locked["camera"] != "" || p.Camera != nil || store.Effective("1000").Camera != nil {
		t.Fatalf("free over the MDM: %+v %v", p.Camera, p.Locked)
	}
	// What it locks for everyone stays refused, said so.
	p.USB = nil
	if e := set(p); e != policy.ErrLockedByOrganization.Error() {
		t.Fatalf("usb locked for everyone: %q", e)
	}
}

// The refusals of the policy say who set what they refuse: the
// administrator, or the organisation for a lock of its MDM.
func TestRefusalsSayWhoSetIt(t *testing.T) {
	required := policy.Policy{Vault: &policy.Setting[bool]{Value: true, Imposed: true}}
	if err := vaultRequired(required); err != errVaultRequired {
		t.Fatalf("vault, administrator: %v", err)
	}
	required.Locked = map[string]policy.Lock{"vault": policy.LockPerson}
	if err := vaultRequired(required); !errors.Is(err, errVaultRequired) || err.Error() != "Le code de déverrouillage est imposé par votre organisation." {
		t.Fatalf("vault, MDM: %v", err)
	}
	if err := vaultRequired(policy.Policy{Locked: required.Locked}); err != nil {
		t.Fatalf("vault not required: %v", err)
	}
	off := &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	if got := copyRefusal(policy.Policy{IsletCopies: off}); got != "La copie de cet îlot est interdite par l’administrateur." {
		t.Fatalf("copies, administrator: %q", got)
	}
	if got := copyRefusal(policy.Policy{IsletCopies: off, Locked: map[string]policy.Lock{"isletCopies": policy.LockAll}}); got != "La copie de cet îlot est interdite par votre organisation." {
		t.Fatalf("copies, MDM: %q", got)
	}
	if got := copyRefusal(policy.Policy{Locked: map[string]policy.Lock{"isletCopies": policy.LockAll}}); got != "La copie de cet îlot est interdite par l’administrateur." {
		t.Fatalf("copies of an islet, administrator: %q", got)
	}
}

// The duplication of a person, refused with the import the MDM locks, says
// so.
func TestMDMDuplicationRefused(t *testing.T) {
	tr, store := computer(t, fakeKey{})
	installTestMDM(t, store, tr.person())
	selection := &agentv1.TransferSelection{Purpose: "model", People: []*agentv1.TransferPerson{{Key: tr.person(), Name: "Lucie"}}}
	if _, _, err := tr.duplicatePerson(context.Background(), &agentv1.Request{Id: "new", PersonId: tr.person(), Transfer: selection}); !errors.Is(err, errDuplicationForbidden) || err.Error() != "La duplication de personnes est interdite par votre organisation." {
		t.Fatalf("duplication: %v", err)
	}
}
