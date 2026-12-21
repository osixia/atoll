package policystore

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// A key made for the tests alone, from a fixed seed: the MDM of the tests.
var (
	testMDMKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("m", ed25519.SeedSize)))
	testAnchor = policy.MDMAnchor{Key: testMDMKey.Public().(ed25519.PublicKey), Computer: "poste-01"}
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
	}); err != nil || !changed {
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
		if changed, err := s.InstallMDM(testAnchor, [][]byte{doc}); err != nil || !changed {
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
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("o", ed25519.SeedSize)))
	unlocked := signed(t, policy.MDMComputer, "", 2, nil, policy.Computer{})
	altered := []byte(strings.Replace(string(unlocked), `"signature":"`, `"signature":"AA`, 1))
	for name, set := range map[string][][]byte{
		"older":         {signed(t, policy.MDMComputer, "", 1, nil, policy.Computer{})},
		"same revision": {signed(t, policy.MDMPerson, "p1", 1, nil, policy.Policy{})},
		"altered":       {altered},
		"twice":         {unlocked, unlocked},
		"one invalid":   {unlocked, signed(t, policy.MDMPerson, "p1", 1, nil, policy.Policy{})},
	} {
		if _, err := s.InstallMDM(testAnchor, set); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := s.InstallMDM(policy.MDMAnchor{Key: other.Public().(ed25519.PublicKey), Computer: "poste-01"}, nil); err == nil {
		t.Error("another MDM accepted")
	}
	if !reflect.DeepEqual(s.Computer(), before) {
		t.Fatalf("a refused set applied %+v", s.Computer())
	}
	// The same bytes again change nothing; a newer document lifts.
	if changed, err := s.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMPerson, "p1", 1, map[string]policy.Lock{"usb": policy.LockAll, "camera": policy.LockPerson}, policy.Policy{USB: off(false), Camera: off(false), WiFi: off(false)})}); err != nil || changed {
		t.Fatalf("same document: %v %v", changed, err)
	}
	if changed, err := s.InstallMDM(testAnchor, [][]byte{unlocked}); err != nil || !changed || !s.Computer().ExportAllowed() {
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
	if _, err := s.InstallMDM(testAnchor, [][]byte{org}); err == nil {
		t.Fatal("a document without its file accepted")
	}
	if _, err := s.PutFile(print, 0, uint64(len(picture)), picture); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(testAnchor, [][]byte{org}); err != nil || s.Organization().Name != "Exemple" {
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
	if changed, err := s.InstallMDM(testAnchor, [][]byte{next}); !changed || err != nil {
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
