package policystore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
)

// The CA of an organization and the key of its MDM, made for the tests
// alone: the MDM of the tests.
var (
	testOrg    = orgcatest.New()
	testMDMKey = testOrg.Signer
	testAnchor = policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
)

func signed(t *testing.T, kind, person string, revision uint64, locks map[string]policy.Lock, document any) []byte {
	t.Helper()
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: testAnchor.Computer, Kind: kind, Person: person, Revision: revision, Locks: locks, Document: data}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func off(imposed bool) *policy.Setting[policy.Permission] {
	return &policy.Setting[policy.Permission]{Value: false, Imposed: imposed}
}

func managedStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetComputer(policy.Computer{PublicName: &policy.Setting[string]{Value: "Portable de Lucie"}}); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.InstallMDM(testAnchor, [][]byte{
		signed(t, policy.MDMComputer, "", 1, map[string]policy.Lock{"export": policy.LockAll, "import": policy.LockPerson, "startScreenReader": policy.LockAll},
			policy.Computer{Export: &policy.Setting[bool]{Value: false}, Import: &policy.Setting[bool]{Value: false}, StartScreenReader: &policy.Setting[bool]{Value: true}, BatteryWarning: &policy.Setting[int]{Value: 20}}),
		signed(t, policy.MDMPerson, "p1", 1, map[string]policy.Lock{"usb": policy.LockAll, "camera": policy.LockPerson}, policy.Policy{USB: off(false), Camera: off(false), WiFi: off(false)}),
	}, nil, time.Now()); err != nil || !changed {
		t.Fatalf("install: %v %v", changed, err)
	}
	return s, dir
}

// Zero means unlimited. It must survive a restart and only the
// organisation can switch a locked rate to or from that value.
func TestMDMDownloadRate(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for revision, rate := range []int{4, 0, 1} {
		doc := signed(t, policy.MDMComputer, "", uint64(revision+1),
			map[string]policy.Lock{"updateDownloadMiB": policy.LockAll},
			policy.Computer{UpdateDownloadMiB: &policy.Setting[int]{Value: rate}})
		if changed, err := s.InstallMDM(testAnchor, [][]byte{doc}, nil, time.Now()); err != nil || !changed {
			t.Fatalf("install rate %d: %v, %v", rate, changed, err)
		}
		s, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if s.ShownComputer().Locked["updateDownloadMiB"] != policy.LockAll {
			t.Fatal("download rate appears editable")
		}
		asked := s.Computer()
		asked.UpdateDownloadMiB = &policy.Setting[int]{Value: 2}
		if _, err := s.SetComputer(asked); !errors.Is(err, policy.ErrLockedByOrganization) {
			t.Fatalf("override of rate %d: %v", rate, err)
		}
		if got := s.Computer().DownloadMiBPerSecond(); got != rate {
			t.Fatalf("download rate %d, want %d", got, rate)
		}
	}
}

// What the MDM locks for everyone is refused to the administrator, for the
// computer and for a person; what it locks for the person, the
// administrator lifts; what it leaves free is a default, which the
// administrator imposes in its turn.
func TestMDMLocks(t *testing.T) {
	s, _ := managedStore(t)
	c := s.Computer()
	if c.ExportAllowed() || c.ImportAllowed() || c.PublicName.Value != "Portable de Lucie" || c.BatteryWarning.Value != 20 || c.BatteryWarning.Imposed || !c.StartScreenReader.Imposed {
		t.Fatalf("computer in force %+v", c)
	}
	if s.ComputerSetBy("export") != policy.SetByOrganization || s.ComputerSetBy("publicName") != policy.SetByAdministrator {
		t.Fatal("set by, computer")
	}
	if shown := s.ShownComputer(); shown.Locked["export"] != policy.LockAll || shown.Locked["import"] != policy.LockPerson {
		t.Fatalf("shown %v", shown.Locked)
	}
	// Locked for everyone: refused in the administrator mode.
	asked := s.Computer()
	asked.Export = &policy.Setting[bool]{Value: true}
	if _, err := s.SetComputer(asked); !errors.Is(err, policy.ErrLockedByOrganization) {
		t.Fatalf("export locked for everyone changed: %v", err)
	}
	// Locked for the person: lifted by the administrator.
	asked = s.Computer()
	asked.Import = &policy.Setting[bool]{Value: true}
	if changed, err := s.SetComputer(asked); err != nil || !changed || !s.Computer().ImportAllowed() {
		t.Fatalf("import lifted: %v %v", changed, err)
	}
	// Free: the MDM's default, then imposed by the administrator.
	asked = s.Computer()
	asked.BatteryWarning = &policy.Setting[int]{Value: 30, Imposed: true}
	if _, err := s.SetComputer(asked); err != nil || !reflect.DeepEqual(s.Computer().BatteryWarning, asked.BatteryWarning) {
		t.Fatalf("free value imposed: %v %+v", err, s.Computer().BatteryWarning)
	}
	// The person: refused for everyone, lifted for the person.
	p, _ := s.Get("p1")
	if !reflect.DeepEqual(p.USB, off(true)) || !reflect.DeepEqual(p.Camera, off(true)) || !reflect.DeepEqual(p.WiFi, off(false)) {
		t.Fatalf("person in force %+v %+v %+v", p.USB, p.Camera, p.WiFi)
	}
	if s.SetBy("p1", "usb") != policy.SetByOrganization || s.SetBy("p2", "usb") != policy.SetByAdministrator {
		t.Fatal("set by, person")
	}
	// The policy applied says them too, for the refusals; never the one
	// written back.
	if s.Effective("p1").Locked["usb"] != policy.LockAll || p.Locked != nil {
		t.Fatalf("locks applied %v, read to write %v", s.Effective("p1").Locked, p.Locked)
	}
	p.USB = &policy.Setting[policy.Permission]{Value: true}
	if _, err := s.Set("p1", p); !errors.Is(err, policy.ErrLockedByOrganization) {
		t.Fatalf("usb locked for everyone changed: %v", err)
	}
	p, _ = s.Get("p1")
	p.Camera = &policy.Setting[policy.Permission]{Value: true}
	if _, err := s.Set("p1", p); err != nil || s.Effective("p1").Camera.Imposed {
		t.Fatalf("camera lifted: %v %+v", err, s.Effective("p1").Camera)
	}
	// The setting changed elsewhere in the policy keeps the locks.
	p, _ = s.Get("p1")
	p.KeyboardLayout = &policy.Setting[string]{Value: "fr"}
	if _, err := s.Set("p1", p); err != nil || !s.Effective("p1").USB.Imposed {
		t.Fatalf("another setting: %v", err)
	}
	// The organisation is the MDM's for everyone.
	if _, err := s.SetOrganization(policy.Organization{Name: "Maison"}); !errors.Is(err, policy.ErrLockedByOrganization) {
		t.Fatalf("organisation changed under an MDM: %v", err)
	}
	if changed, err := s.ImportOrganization(policy.Organization{Name: "Maison"}); err != nil || changed {
		t.Fatalf("organisation imported under an MDM: %v %v", changed, err)
	}
	if shown := s.ShownOrganization(); shown.Locked["name"] != policy.LockAll {
		t.Fatalf("organisation shown %v", shown.Locked)
	}
}

// An import never lifts a lock of the MDM; without one, it replaces the
// choices of the administrator.
func TestMDMImport(t *testing.T) {
	s, _ := managedStore(t)
	folder := policy.Computer{Export: &policy.Setting[bool]{Value: true}, Import: &policy.Setting[bool]{Value: true}, BatteryWarning: &policy.Setting[int]{Value: 25}}
	next, err := s.ImportedComputer(folder)
	if err != nil || next.ExportAllowed() || next.ImportAllowed() || next.BatteryWarning.Value != 25 || next.PublicName != nil {
		t.Fatalf("imported %+v %v", next, err)
	}
	if _, err := s.ImportComputer(next); err != nil || !reflect.DeepEqual(s.Computer(), next) {
		t.Fatalf("import written: %v %+v", err, s.Computer())
	}
	// The policy of a person from a folder: what the MDM locks stays, never
	// refused, the rest kept as the administrator's.
	allowed := &policy.Setting[policy.Permission]{Value: true}
	if _, err := s.ImportPerson("p1", policy.Policy{USB: allowed, Camera: allowed, KeyboardLayout: &policy.Setting[string]{Value: "fr"}}); err != nil {
		t.Fatalf("person imported: %v", err)
	}
	if p := s.Effective("p1"); !reflect.DeepEqual(p.USB, off(true)) || !reflect.DeepEqual(p.Camera, off(true)) || p.KeyboardLayout.Value != "fr" {
		t.Fatalf("person imported over the locks %+v %+v %+v", p.USB, p.Camera, p.KeyboardLayout)
	}
	free, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := free.SetComputer(policy.Computer{Export: &policy.Setting[bool]{Value: false, Imposed: true}}); err != nil {
		t.Fatal(err)
	}
	if next, err := free.ImportedComputer(folder); err != nil || !reflect.DeepEqual(next, folder) {
		t.Fatalf("without MDM %+v %v", next, err)
	}
}

// The documents of the MDM are checked again and applied again at each
// start; one changed on the disk refuses the start, lifting nothing.
func TestMDMReapplied(t *testing.T) {
	s, dir := managedStore(t)
	revision := s.Revision("p1")
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Computer().ExportAllowed() || !again.Effective("p1").USB.Imposed || again.Revision("p1") != revision || !again.Managed() {
		t.Fatal("not applied again at the start")
	}
	path := filepath.Join(dir, mdmDir, computerFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"signature":"`, `"signature":"AA`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("a document changed on the disk accepted")
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Anything else among the documents of the people refuses it too.
	stray := filepath.Join(dir, mdmDir, peopleDir, "Autre.json")
	if err := os.WriteFile(stray, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("a stray file among the documents of the MDM accepted")
	}
	if err := os.Remove(stray); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, mdmDir, mdmAnchorFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("documents of the MDM without their anchor accepted")
	}
}

// A document older, the same revision changed, altered, for another
// computer or from another MDM, is refused, and so is the whole set it
// came in: the last valid stays applied. A newer one lifts a lock.
func TestMDMInstallRefused(t *testing.T) {
	s, _ := managedStore(t)
	before := s.Computer()
	other := orgcatest.New()
	unlocked := signed(t, policy.MDMComputer, "", 2, nil, policy.Computer{})
	altered := []byte(strings.Replace(string(unlocked), `"signature":"`, `"signature":"AA`, 1))
	for name, set := range map[string][][]byte{
		"older":         {signed(t, policy.MDMComputer, "", 1, nil, policy.Computer{})},
		"same revision": {signed(t, policy.MDMPerson, "p1", 1, nil, policy.Policy{})},
		"altered":       {altered},
		"twice":         {unlocked, unlocked},
		"one invalid":   {unlocked, signed(t, policy.MDMPerson, "p1", 1, nil, policy.Policy{})},
	} {
		if _, err := s.InstallMDM(testAnchor, set, nil, time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := s.InstallMDM(policy.MDMAnchor{Authorities: other.Authorities(), Computer: "poste-01"}, nil, nil, time.Now()); err == nil {
		t.Error("another MDM accepted")
	}
	if !reflect.DeepEqual(s.Computer(), before) {
		t.Fatalf("a refused set applied %+v", s.Computer())
	}
	// The same bytes again change nothing; a newer document lifts.
	if changed, err := s.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMPerson, "p1", 1, map[string]policy.Lock{"usb": policy.LockAll, "camera": policy.LockPerson}, policy.Policy{USB: off(false), Camera: off(false), WiFi: off(false)})}, nil, time.Now()); err != nil || changed {
		t.Fatalf("same document: %v %v", changed, err)
	}
	if changed, err := s.InstallMDM(testAnchor, [][]byte{unlocked}, nil, time.Now()); err != nil || !changed || !s.Computer().ExportAllowed() {
		t.Fatalf("newer document: %v %v", changed, err)
	}
}

// The files of a document of the MDM are kept before it, and stay while it
// refers to them; the policy of a person removed goes, the MDM's stays.
func TestMDMFilesAndRemoval(t *testing.T) {
	s, dir := managedStore(t)
	picture := []byte("picture")
	sum := sha256.Sum256(picture)
	print := hex.EncodeToString(sum[:])
	org := signed(t, policy.MDMOrganization, "", 1, nil, policy.Organization{Name: "Exemple", Background: policy.FileRef(print)})
	if _, err := s.InstallMDM(testAnchor, [][]byte{org}, nil, time.Now()); err == nil {
		t.Fatal("a document without its file accepted")
	}
	if _, err := s.PutFile(print, 0, uint64(len(picture)), picture); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(testAnchor, [][]byte{org}, nil, time.Now()); err != nil || s.Organization().Name != "Exemple" {
		t.Fatalf("organisation: %v %+v", err, s.Organization())
	}
	if _, err := s.SetComputer(s.Computer()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, filesDir, print)); err != nil {
		t.Fatalf("file of the MDM removed: %v", err)
	}
	p, _ := s.Get("p1")
	p.KeyboardLayout = &policy.Setting[string]{Value: "fr"}
	if _, err := s.Set("p1", p); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("p1"); err != nil {
		t.Fatal(err)
	}
	if e := s.Effective("p1"); e.KeyboardLayout != nil || !e.USB.Imposed {
		t.Fatalf("after removal %+v", e)
	}
}

func TestMDMIncompleteSet(t *testing.T) {
	for _, path := range []string{computerFile, filepath.Join(peopleDir, "p1.json"), mdmInventory} {
		t.Run(path, func(t *testing.T) {
			_, dir := managedStore(t)
			if err := os.Remove(filepath.Join(dir, mdmDir, path)); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(dir); err == nil {
				t.Fatal("missing document silently lifted its locks")
			}
			system := &Store{dir: dir}
			if err := system.loadSystemMDM(); (err == nil) != (path == filepath.Join(peopleDir, "p1.json")) {
				t.Fatalf("system documents: %v", err)
			}
		})
	}
}

func TestMDMAtomicPublication(t *testing.T) {
	s, dir := managedStore(t)
	old, err := os.ReadFile(filepath.Join(dir, mdmDir, computerFile))
	if err != nil {
		t.Fatal(err)
	}
	next := signed(t, policy.MDMComputer, "", 2, nil, policy.Computer{})
	if changed, err := s.InstallMDM(testAnchor, [][]byte{next}, nil, time.Now()); !changed || err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil || !again.Computer().ExportAllowed() || !again.Effective("p1").USB.Imposed {
		t.Fatal("incomplete set", err)
	}
	if err := os.WriteFile(filepath.Join(dir, mdmDir, computerFile), old, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("mixed revisions accepted")
	}
}

func TestMDMFailedPublicationPreservesCurrentSet(t *testing.T) {
	s, dir := managedStore(t)
	// Fail during staging, after writing the computer but before publishing.
	next := *s.mdm
	next.computer = &mdmDoc{raw: []byte("{}")}
	next.people = map[string]*mdmDoc{"../invalid": s.mdm.people["p1"]}
	if published, err := s.publishMDM(&next); published || err == nil {
		t.Fatal("published incomplete set")
	}
	again, err := Open(dir)
	if err != nil || again.Computer().ExportAllowed() || !again.Effective("p1").USB.Imposed {
		t.Fatal("lost active restrictions", err)
	}
	if staged, err := filepath.Glob(filepath.Join(dir, ".mdm-*")); err != nil || len(staged) != 0 {
		t.Fatal("staging directory retained", err)
	}
}

// A power cut or a stop while a set is written leaves its staging, or the
// former set once exchanged: the next start removes it, the set in place
// untouched.
func TestMDMCutPublicationRemovedAtStart(t *testing.T) {
	_, dir := managedStore(t)
	for _, name := range []string{".mdm-1234", ".mdm-5678"} {
		if err := os.MkdirAll(filepath.Join(dir, name, peopleDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, ".policy-9"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	again, err := Open(dir)
	if err != nil || again.Computer().ExportAllowed() || !again.Effective("p1").USB.Imposed {
		t.Fatal("lost active restrictions", err)
	}
	if left, err := filepath.Glob(filepath.Join(dir, ".mdm-*")); err != nil || len(left) != 0 {
		t.Fatal("cut publication kept", left, err)
	}
}

// A second start while a set is written leaves its staging whole, and the
// set in place: only what nobody holds goes.
func TestMDMStagingHeldKept(t *testing.T) {
	_, dir := managedStore(t)
	before, err := os.ReadFile(filepath.Join(dir, mdmDir, mdmInventory))
	if err != nil {
		t.Fatal(err)
	}
	written, cut := filepath.Join(dir, ".mdm-1234"), filepath.Join(dir, ".mdm-5678")
	for _, path := range []string{written, cut} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, computerFile), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	held, err := lockStaging(written)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(written, computerFile)); err != nil {
		t.Fatal("staging being written touched", err)
	}
	if _, err := os.Stat(cut); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cut staging kept", err)
	}
	if after, err := os.ReadFile(filepath.Join(dir, mdmDir, mdmInventory)); err != nil || !bytes.Equal(before, after) {
		t.Fatal("set in place touched", err)
	}
	// Its writer gone, the next start removes it.
	held.Close()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(written); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cut staging kept", err)
	}
}

// Starts repeated while sets are published: each published whole.
func TestMDMPublicationDuringStarts(t *testing.T) {
	s, dir := managedStore(t)
	done := make(chan struct{})
	started := make(chan struct{})
	go func() {
		defer close(started)
		for {
			select {
			case <-done:
				return
			default:
				s.removeCutMDM()
			}
		}
	}()
	for range 40 {
		next := *s.mdm
		published, err := s.publishMDM(&next)
		if err != nil && published {
			t.Error("published, not kept", err)
		}
		if _, err := os.Stat(filepath.Join(dir, mdmDir, mdmInventory)); err != nil {
			t.Error("incomplete set in place", err)
			break
		}
		check := &Store{dir: dir}
		if err := check.loadMDM(); err != nil {
			t.Error("set in place does not read", err)
			break
		}
	}
	close(done)
	<-started
}

// The revocation lists of the CAs of the organization (ARCHITECTURE.md
// 6.0, « Autorités »): kept with the documents, the most recent of each
// CA, never an older one, that of another CA left out; a key revoked is
// refused, its replacement, certified by the same CA, accepted without a
// new enrollment; a document kept, signed by the revoked key, no longer
// holds back the next by its revision.
func TestMDMRevocationLists(t *testing.T) {
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	sign := func(signer orgca.Signer, revision uint64, document policy.Computer) []byte {
		t.Helper()
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMComputer, Revision: revision, Document: data}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	stolen := org.Signer
	// The thief signs with the highest revision.
	if _, err := s.InstallMDM(anchor, [][]byte{sign(stolen, ^uint64(0), policy.Computer{})}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	serial, err := orgca.SerialNumber(stolen.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first, err := org.Authority.Revoke(big.NewInt(1), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	revoking, err := org.Authority.Revoke(big.NewInt(2), []*big.Int{serial}, now)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := orgcatest.New().Authority.Revoke(big.NewInt(7), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	// A list alone, the older first, then a more recent one: each kept.
	if changed, err := s.InstallMDM(anchor, nil, [][]byte{first, foreign}, now); err != nil || !changed {
		t.Fatalf("first list: %v %v", changed, err)
	}
	replacement := org.NewSigner()
	locked := policy.Computer{Export: &policy.Setting[bool]{Value: false}}
	if changed, err := s.InstallMDM(anchor, [][]byte{sign(replacement, 1, locked)}, [][]byte{revoking}, now); err != nil || !changed {
		t.Fatalf("new key with the list that revokes the former: %v %v", changed, err)
	}
	if s.Computer().ExportAllowed() {
		t.Fatal("document of the new key not applied")
	}
	// The revoked key is refused from now on, even with the older list.
	if _, err := s.InstallMDM(anchor, [][]byte{sign(stolen, 2, policy.Computer{})}, [][]byte{first}, now); err == nil {
		t.Fatal("document of a revoked key accepted")
	}
	// Kept across a start, under the name of its CA.
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.InstallMDM(anchor, [][]byte{sign(stolen, 3, policy.Computer{})}, nil, now); err == nil {
		t.Fatal("revoked key accepted after a start: the list was lost")
	}
	if changed, err := again.InstallMDM(anchor, nil, [][]byte{first}, now); err != nil || changed {
		t.Fatalf("older list: %v %v", changed, err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, mdmDir, revocationDir))
	if err != nil || len(entries) != 1 {
		t.Fatalf("lists kept: %v %d", err, len(entries))
	}
	kept, err := os.ReadFile(filepath.Join(dir, mdmDir, revocationDir, entries[0].Name()))
	if err != nil || !bytes.Equal(kept, revoking) {
		t.Fatal("not the most recent list kept", err)
	}
	// One removed brings back no older state: the set is refused.
	if err := os.Remove(filepath.Join(dir, mdmDir, revocationDir, entries[0].Name())); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("a list removed went unnoticed")
	}
	if err := os.WriteFile(filepath.Join(dir, mdmDir, revocationDir, entries[0].Name()), kept, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, mdmDir, revocationDir, entries[0].Name()), filepath.Join(dir, mdmDir, revocationDir, "00"+revocationExt)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("a list under another name accepted")
	}
}

// A certificate expired by the clock of the computer is refused when a
// document comes; the documents kept are read again at a start.
func TestMDMExpiredCertificate(t *testing.T) {
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	now := time.Now()
	short, err := org.Authority.NewSigner("MDM", now.Add(-time.Hour), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMComputer, Revision: 1, Document: []byte(`{}`)}, short)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, [][]byte{raw}, nil, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired certificate accepted")
	}
	if _, err := s.InstallMDM(anchor, [][]byte{raw}, nil, now); err != nil {
		t.Fatal(err)
	}
	// Its certificate expired since: the computer keeps what it applied.
	if _, err := Open(dir); err != nil {
		t.Fatalf("kept document refused at a start: %v", err)
	}
}
