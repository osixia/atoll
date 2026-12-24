package policystore

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
)

// copyStore is managedStore with p2 added from p1, whose document of the
// MDM locks the USB for everyone and the camera for the person.
func copyStore(t *testing.T) (*Store, string) {
	t.Helper()
	s, dir := managedStore(t)
	model, err := s.Get("p1")
	if err != nil {
		t.Fatal(err)
	}
	copied, err := s.ImportPersonFrom("p2", model, s.MDMDocument("p1"))
	if err != nil || !copied {
		t.Fatalf("copy: %v %v", copied, err)
	}
	return s, dir
}

func lockedLikeP1(t *testing.T, s *Store, person string) {
	t.Helper()
	p := s.Effective(person)
	if p.Locked["usb"] != policy.LockAll || p.Locked["camera"] != policy.LockPerson || p.USB == nil || p.USB.Value {
		t.Fatalf("rules of %s: %+v", person, p)
	}
	if got, want := s.SetBy(person, "usb"), policy.SetBy(map[string]policy.Lock{"usb": policy.LockAll}, "usb"); got != want {
		t.Fatalf("set by %q, want %q", got, want)
	}
	asked := s.Effective(person)
	asked.Locked = nil
	asked.USB = &policy.Setting[policy.Permission]{Value: true}
	if _, err := s.Set(person, asked); !errors.Is(err, policy.ErrLockedByOrganization) {
		t.Fatalf("a lock for everyone of the copy changed: %v", err)
	}
}

// The person added holds the rules of the MDM of the person copied, locks
// included, without the MDM: after a restart too, and the person copied
// removed.
func TestMDMCopyFromManagedPerson(t *testing.T) {
	s, dir := copyStore(t)
	lockedLikeP1(t, s, "p2")
	// Her imported settings may hold choices older than the locks.
	if got := s.OwnChoicesToClear("p2"); !slices.Equal(got, []string{"usb"}) {
		t.Fatalf("own choices to clear %v", got)
	}
	if _, kept := s.people["p2"]; kept {
		t.Fatalf("the rules of the MDM copied as the administrator's: %+v", s.people["p2"])
	}
	if local, from := s.MDMOrigin("p2"); !local || from != "p1" {
		t.Fatalf("origin: %v %q", local, from)
	}
	if local, from := s.MDMOrigin("p1"); local || from != "" {
		t.Fatalf("origin of p1: %v %q", local, from)
	}
	if err := s.Remove("p1"); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("start refused: %v", err)
	}
	lockedLikeP1(t, again, "p2")
	// The lock for the person the administrator lifts, as under her own.
	asked := again.Effective("p2")
	asked.Locked = nil
	asked.Camera = &policy.Setting[policy.Permission]{Value: true}
	if _, err := again.Set("p2", asked); err != nil || again.Effective("p2").Locked["camera"] != "" {
		t.Fatalf("lift: %v %+v", err, again.Effective("p2").Locked)
	}
}

// From a person without rules of the MDM, the rules of the administrator
// alone.
func TestMDMCopyFromLocalPerson(t *testing.T) {
	s, _ := managedStore(t)
	if _, err := s.Set("p3", policy.Policy{Camera: off(true)}); err != nil {
		t.Fatal(err)
	}
	if s.MDMDocument("p3") != nil {
		t.Fatal("a document of the MDM for p3")
	}
	model, _ := s.Get("p3")
	copied, err := s.ImportPersonFrom("p4", model, s.MDMDocument("p3"))
	if err != nil || copied {
		t.Fatalf("copy: %v %v", copied, err)
	}
	p := s.Effective("p4")
	if p.Locked != nil || p.Camera == nil || !p.Camera.Imposed {
		t.Fatalf("rules: %+v", p)
	}
	if local, from := s.MDMOrigin("p4"); !local || from != "" {
		t.Fatalf("origin: %v %q", local, from)
	}
}

// The first document the MDM gives the person takes the place of her copy.
func TestMDMCopyReplaced(t *testing.T) {
	s, dir := copyStore(t)
	installDocs(t, s, signed(t, policy.MDMPerson, "p2", 1, nil, policy.Policy{WiFi: off(false)}))
	if p := s.Effective("p2"); p.Locked != nil || p.USB != nil {
		t.Fatalf("the copy still holds: %+v", p)
	}
	if local, from := s.MDMOrigin("p2"); local || from != "" {
		t.Fatalf("origin: %v %q", local, from)
	}
	if _, err := os.Lstat(filepath.Join(dir, mdmDir, copiesDir, "p2.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("copy kept: %v", err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("start refused: %v", err)
	}
	if p := again.Effective("p2"); p.Locked != nil || p.USB != nil {
		t.Fatalf("after a restart: %+v", p)
	}
}

// A copy changed is refused: given, she has the rules of the
// administrator alone; kept, it refuses the start, as any document of
// the MDM; removed, too.
func TestMDMCopyAltered(t *testing.T) {
	s, _ := managedStore(t)
	raw := s.MDMDocument("p1")
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	var payload map[string]json.RawMessage
	var data []byte
	if err := json.Unmarshal(envelope["payload"], &data); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	payload["locks"] = json.RawMessage(`{}`)
	data, _ = json.Marshal(payload)
	envelope["payload"], _ = json.Marshal(data)
	altered, _ := json.Marshal(envelope)
	model, _ := s.Get("p1")
	if copied, err := s.ImportPersonFrom("p2", model, altered); err != nil || copied {
		t.Fatalf("an altered copy held: %v %v", copied, err)
	}
	if p := s.Effective("p2"); p.Locked != nil {
		t.Fatalf("locks of an altered copy: %+v", p.Locked)
	}

	s, dir := copyStore(t)
	path := filepath.Join(dir, mdmDir, copiesDir, "p2.json")
	kept, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func() error{
		func() error { return os.WriteFile(path, append([]byte(" "), kept...), 0o600) },
		func() error { return os.WriteFile(path, altered, 0o600) },
		func() error { return os.Remove(path) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); err == nil {
			t.Fatal("a copy changed read")
		}
		if err := os.WriteFile(path, kept, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("start refused: %v", err)
	}
}

// A document of another organisation gives no rule of the MDM; one for
// another computer of the organisation, carried by an export, holds
// (ARCHITECTURE.md 8.2): without the MDM, after a restart too, its
// revision never compared to those of this computer, until the first
// document the MDM gives the person takes its place.
func TestMDMCopyOtherOrganization(t *testing.T) {
	s, dir := managedStore(t)
	other := orgcatest.New()
	document, _ := json.Marshal(policy.Policy{USB: off(false), Bluetooth: off(false)})
	locks := map[string]policy.Lock{"usb": policy.LockAll}
	foreign, err := policy.SignMDM(policy.MDMDocument{Computer: testAnchor.Computer, Kind: policy.MDMPerson, Person: "p9", Revision: 1, Locks: locks, Document: document}, other.Signer)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := s.ImportPersonFrom("p5", policy.Policy{Camera: off(true)}, foreign)
	if err != nil || copied {
		t.Fatalf("copy of another organisation: %v %v", copied, err)
	}
	if p := s.Effective("p5"); p.Locked != nil || p.Camera == nil || !p.Camera.Imposed {
		t.Fatalf("rules: %+v", p)
	}
	// Signed for another computer, for the person p1 there, at a revision
	// lower than this computer's own document of p1 would be.
	installDocs(t, s, signed(t, policy.MDMPerson, "p1", 7, nil, policy.Policy{}))
	elsewhere, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-02", Kind: policy.MDMPerson, Person: "p1", Revision: 1, Locks: locks, Document: document}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if copied, err := s.ImportPersonFrom("p6", policy.Policy{Camera: off(true)}, elsewhere); err != nil || !copied {
		t.Fatalf("copy of another computer: %v %v", copied, err)
	}
	check := func(s *Store) {
		t.Helper()
		p := s.Effective("p6")
		if p.Locked["usb"] != policy.LockAll || p.USB == nil || bool(p.USB.Value) || p.Camera == nil || !p.Camera.Imposed {
			t.Fatalf("rules of the person imported: %+v", p)
		}
		// Another computer's person: none of this computer named.
		if local, from := s.MDMOrigin("p6"); !local || from != "" {
			t.Fatalf("origin: %v %q", local, from)
		}
	}
	check(s)
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("start refused: %v", err)
	}
	check(again)
	installDocs(t, again, signed(t, policy.MDMPerson, "p1", 7, nil, policy.Policy{}), signed(t, policy.MDMPerson, "p6", 1, nil, policy.Policy{WiFi: off(false)}))
	if p := again.Effective("p6"); p.Locked != nil || p.USB != nil {
		t.Fatalf("the copy still holds: %+v", p)
	}
	if _, err := os.Lstat(filepath.Join(dir, mdmDir, copiesDir, "p6.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("copy kept: %v", err)
	}
}

// A document carried by an export, signed by a key the lists of this
// computer revoke, gives no rule of the MDM.
func TestMDMCopyRevokedKey(t *testing.T) {
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := s.InstallMDM(anchor, [][]byte{signedBy(t, org.Signer, policy.MDMOrganization, 1, policy.Organization{Name: "Orga"})}, nil, now); err != nil {
		t.Fatal(err)
	}
	stolen := org.NewSigner()
	document, _ := json.Marshal(policy.Policy{USB: off(false)})
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-02", Kind: policy.MDMPerson, Person: "p1", Revision: 1, Locks: map[string]policy.Lock{"usb": policy.LockAll}, Document: document}, stolen)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := orgca.SerialNumber(stolen.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	list, err := org.Authority.Revoke(big.NewInt(1), []*big.Int{serial}, now)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := s.InstallMDM(anchor, nil, [][]byte{list}, now); err != nil || !changed {
		t.Fatalf("list: %v %v", changed, err)
	}
	if copied, err := s.ImportPersonFrom("p2", policy.Policy{Camera: off(true)}, raw); err != nil || copied {
		t.Fatalf("copy of a revoked key: %v %v", copied, err)
	}
	if p := s.Effective("p2"); p.Locked != nil || p.USB != nil || p.Camera == nil {
		t.Fatalf("rules: %+v", p)
	}
}

// An older document than the one this computer applies to the person
// copied is replaced by the latter; the person removed takes her copy
// with her.
func TestMDMCopyRevisionAndRemove(t *testing.T) {
	s, dir := managedStore(t)
	old := s.MDMDocument("p1")
	installDocs(t, s, signed(t, policy.MDMPerson, "p1", 2, map[string]policy.Lock{"usb": policy.LockAll}, policy.Policy{USB: off(false), Bluetooth: off(false)}))
	model, _ := s.Get("p1")
	if copied, err := s.ImportPersonFrom("p2", model, old); err != nil || !copied {
		t.Fatalf("copy: %v %v", copied, err)
	}
	if p := s.Effective("p2"); p.Bluetooth == nil || p.Locked["camera"] != "" {
		t.Fatalf("an older copy held: %+v", p)
	}
	if err := s.Remove("p2"); err != nil {
		t.Fatal(err)
	}
	if p := s.Effective("p2"); p.Locked != nil {
		t.Fatalf("copy kept after removal: %+v", p)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("start refused: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, mdmDir, copiesDir, "p2.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("copy kept: %v", err)
	}
}

// Without an MDM, the document given is left out.
func TestMDMCopyUnmanaged(t *testing.T) {
	managed, _ := managedStore(t)
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if copied, err := s.ImportPersonFrom("p2", policy.Policy{Camera: off(true)}, managed.MDMDocument("p1")); err != nil || copied {
		t.Fatalf("copy: %v %v", copied, err)
	}
	if p := s.Effective("p2"); p.Locked != nil || p.Camera == nil {
		t.Fatalf("rules: %+v", p)
	}
}

func installDocs(t *testing.T, s *Store, raws ...[]byte) {
	t.Helper()
	if changed, err := s.InstallMDM(testAnchor, raws, nil, time.Now()); err != nil || !changed {
		t.Fatalf("install: %v %v", changed, err)
	}
}

// What the copy locks for everyone is cleared from what the administrator
// gave the person (clearLockedForAll, through personLayer), at the start
// too. The copy holds the document of the person copied as it was: a lock
// for everyone that person receives later does not reach it, the document
// the MDM gives the person herself does, and the lift cleared does not
// come back once relaxed.
func TestMDMCopyLockedForAllCleared(t *testing.T) {
	s, dir := copyStore(t)
	// Left by a cut: a value of the administrator under a lock for
	// everyone of the copy.
	if err := os.WriteFile(filepath.Join(dir, peopleDir, "p2.json"), []byte(`{"usb":{"value":true,"imposed":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("start refused: %v", err)
	}
	if p := s.people["p2"]; p.USB != nil {
		t.Fatalf("not cleared at the start: %+v", p.USB)
	}
	lockedLikeP1(t, s, "p2")

	asked := s.Effective("p2")
	asked.Locked = nil
	asked.Camera = &policy.Setting[policy.Permission]{Value: true}
	if _, err := s.Set("p2", asked); err != nil {
		t.Fatal(err)
	}
	installDocs(t, s, signed(t, policy.MDMPerson, "p1", 2, map[string]policy.Lock{"usb": policy.LockAll, "camera": policy.LockAll}, policy.Policy{USB: off(false), Camera: off(false)}))
	if p := s.Effective("p2"); p.Camera == nil || !p.Camera.Value || p.Locked["camera"] != "" {
		t.Fatalf("the source reached the copy: %+v %+v", p.Camera, p.Locked)
	}
	installDocs(t, s, signed(t, policy.MDMPerson, "p2", 1, map[string]policy.Lock{"camera": policy.LockAll}, policy.Policy{Camera: off(false)}))
	if p := s.people["p2"]; p.Camera != nil || len(p.Lifted) != 0 {
		t.Fatalf("lift kept under a lock for everyone: %+v %v", p.Camera, p.Lifted)
	}
	installDocs(t, s, signed(t, policy.MDMPerson, "p2", 2, map[string]policy.Lock{"camera": policy.LockPerson}, policy.Policy{Camera: off(false)}))
	if p := s.Effective("p2"); p.Camera == nil || p.Camera.Value || p.Locked["camera"] != policy.LockPerson {
		t.Fatalf("the lift came back: %+v %+v", p.Camera, p.Locked)
	}
}

// A copy signed under a CA a new organization file retired is read as the
// other documents kept: taken at an import while that CA is kept, it
// keeps that CA until the MDM gives the person her own document, at a
// start too.
func TestMDMCopyRetiredAuthority(t *testing.T) {
	org, next := orgcatest.New(), orgcatest.New()
	now := time.Now()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	person := func(signer orgca.Signer, who string, revision uint64) []byte {
		data, _ := json.Marshal(policy.Policy{USB: off(false)})
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMPerson, Person: who, Revision: revision, Locks: map[string]policy.Lock{"usb": policy.LockAll}, Document: data}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := s.InstallMDM(policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}, [][]byte{
		signedBy(t, org.Signer, policy.MDMOrganization, 1, policy.Organization{Name: "Orga"}),
		person(org.Signer, "p1", 1),
	}, nil, now); err != nil {
		t.Fatal(err)
	}
	model, _ := s.Get("p1")
	if copied, err := s.ImportPersonFrom("p2", model, s.MDMDocument("p1")); err != nil || !copied {
		t.Fatalf("copy before: %v %v", copied, err)
	}
	both := orgFile(t, append(org.Authorities(), next.Authorities()...), org.Signer, "https://mdm.example.org", now.Add(-time.Hour))
	only := orgFile(t, next.Authorities(), next.Signer, "https://mdm.example.org", now.Add(-time.Minute))
	for _, file := range [][]byte{both, only} {
		if changed, _, err := s.ReceiveMDM(MDMReceived{File: file, Now: now}); err != nil || !changed {
			t.Fatalf("file: %v %v", changed, err)
		}
	}
	if len(s.mdm.anchor.Retired) != 1 {
		t.Fatal("former CA not retired")
	}
	if copied, err := s.ImportPersonFrom("p3", model, s.MDMDocument("p1")); err != nil || !copied {
		t.Fatalf("copy under the CA retired: %v %v", copied, err)
	}
	// The person copied receives hers under the new CA: the copies keep
	// the former.
	if changed, _, err := s.ReceiveMDM(MDMReceived{Documents: [][]byte{
		signedBy(t, next.Signer, policy.MDMOrganization, 2, policy.Organization{Name: "Orga 2"}),
		person(next.Signer, "p1", 2),
	}, Now: now}); err != nil || !changed {
		t.Fatalf("documents under the new CA: %v %v", changed, err)
	}
	if len(s.mdm.anchor.Retired) != 1 {
		t.Fatal("CA of the copies dropped")
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("copies under the CA retired refused at a start: %v", err)
	}
	for _, p := range []string{"p2", "p3"} {
		if again.Effective(p).Locked["usb"] != policy.LockAll {
			t.Fatalf("%s: copy lost", p)
		}
	}
	// Their own documents under the new CA: the former goes.
	if changed, _, err := again.ReceiveMDM(MDMReceived{Documents: [][]byte{person(next.Signer, "p2", 1), person(next.Signer, "p3", 1)}, Now: now}); err != nil || !changed {
		t.Fatalf("own documents: %v %v", changed, err)
	}
	if len(again.mdm.anchor.Retired) != 0 {
		t.Fatal("former CA kept without a document under it")
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
}

// A policy imported never lifts what the file of an islet forbids, with or
// without an MDM; what it forbids stays.
func TestImportLiftsNothing(t *testing.T) {
	managed, _ := managedStore(t)
	local, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "osixia/debian", Resets: &policy.Setting[policy.Permission]{Value: true, Imposed: true}, Removals: off(true)}}}
	for name, s := range map[string]*Store{"managed": managed, "local": local} {
		if _, err := s.ImportPersonFrom("p6", p, nil); err != nil {
			t.Fatal(err)
		}
		i, ok := s.Effective("p6").Islets["travail"]
		if !ok || i.Resets != nil || i.Removals == nil || bool(i.Removals.Value) {
			t.Errorf("%s: %+v", name, i)
		}
		// The administrator lifts it here.
		if _, err := s.Set("p6", p); err != nil {
			t.Fatal(err)
		}
		if i := s.Effective("p6").Islets["travail"]; i.Resets == nil || !bool(i.Resets.Value) {
			t.Errorf("%s: not lifted: %+v", name, i)
		}
	}
}
