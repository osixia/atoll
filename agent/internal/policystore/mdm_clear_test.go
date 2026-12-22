package policystore

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

func install(t *testing.T, s *Store, raws ...[]byte) {
	t.Helper()
	if changed, err := s.InstallMDM(testAnchor, raws, nil, time.Now()); err != nil || !changed {
		t.Fatalf("install: %v %v", changed, err)
	}
}

func on(imposed bool) *policy.Setting[policy.Permission] {
	return &policy.Setting[policy.Permission]{Value: true, Imposed: imposed}
}

// personDoc is the MDM's policy of p1: the camera off, by lock, the
// keyboard a default.
func personDoc(t *testing.T, revision uint64, camera policy.Lock) []byte {
	locks := map[string]policy.Lock{}
	if camera != "" {
		locks["camera"] = camera
	}
	return signed(t, policy.MDMPerson, "p1", revision, locks, policy.Policy{Camera: off(false), WiFi: off(false)})
}

// liftedStore is a store whose administrator lifted the camera of p1 the
// MDM locks for the person, and imposed the Wi-Fi it leaves free.
func liftedStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	install(t, s, personDoc(t, 1, policy.LockPerson))
	p, _ := s.Get("p1")
	p.Camera = on(false)
	p.WiFi = on(true)
	if _, err := s.Set("p1", p); err != nil {
		t.Fatal(err)
	}
	if e := s.Effective("p1"); e.Camera.Imposed || !bool(e.Camera.Value) || !slices.Equal(s.people["p1"].Lifted, []string{"camera"}) {
		t.Fatalf("lifted %+v %v", e.Camera, s.people["p1"].Lifted)
	}
	return s, dir
}

// Locked for everyone, the lift of the administrator goes, on disk too:
// locked again for the person, the MDM's holds; the other settings stay.
func TestMDMLockAllClearsLift(t *testing.T) {
	s, dir := liftedStore(t)
	install(t, s, personDoc(t, 2, policy.LockAll))
	if s.people["p1"].Lifted != nil || s.people["p1"].Camera != nil {
		t.Fatalf("lift kept %+v", s.people["p1"])
	}
	install(t, s, personDoc(t, 3, policy.LockPerson))
	if e := s.Effective("p1"); !reflect.DeepEqual(e.Camera, off(true)) || !reflect.DeepEqual(e.WiFi, on(true)) {
		t.Fatalf("after LockPerson %+v %+v", e.Camera, e.WiFi)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if e := again.Effective("p1"); !reflect.DeepEqual(e.Camera, off(true)) || !reflect.DeepEqual(e.WiFi, on(true)) {
		t.Fatalf("after restart %+v %+v", e.Camera, e.WiFi)
	}
}

// A value the administrator imposed, locked for everyone then free, gives
// way to the MDM's; the other settings of the computer stay.
func TestMDMLockAllClearsImposed(t *testing.T) {
	s, _ := managedStore(t)
	asked := s.Computer()
	asked.BatteryWarning = &policy.Setting[int]{Value: 30, Imposed: true}
	if _, err := s.SetComputer(asked); err != nil {
		t.Fatal(err)
	}
	doc := func(revision uint64, locks map[string]policy.Lock) []byte {
		return signed(t, policy.MDMComputer, "", revision, locks, policy.Computer{BatteryWarning: &policy.Setting[int]{Value: 20}})
	}
	install(t, s, doc(2, map[string]policy.Lock{"batteryWarning": policy.LockAll}))
	install(t, s, doc(3, nil))
	c := s.Computer()
	if !reflect.DeepEqual(c.BatteryWarning, &policy.Setting[int]{Value: 20}) || c.PublicName.Value != "Portable de Lucie" {
		t.Fatalf("after free %+v %+v", c.BatteryWarning, c.PublicName)
	}
}

// A document refused clears nothing.
func TestMDMRefusedClearsNothing(t *testing.T) {
	s, dir := liftedStore(t)
	path := filepath.Join(dir, peopleDir, "p1.json")
	before, _ := os.ReadFile(path)
	if _, err := s.InstallMDM(testAnchor, [][]byte{personDoc(t, 1, policy.LockAll)}, nil, time.Now()); err == nil {
		t.Fatal("older revision installed")
	}
	bad := personDoc(t, 5, policy.LockAll)
	bad[len(bad)/2] ^= 1
	if _, err := s.InstallMDM(testAnchor, [][]byte{bad}, nil, time.Now()); err == nil {
		t.Fatal("altered document installed")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || !slices.Equal(s.people["p1"].Lifted, []string{"camera"}) {
		t.Fatalf("cleared by a refused document: %s", after)
	}
}

// Cut between the installation and the clearing: done at the next start,
// or before the next installation, never the lift back.
func TestMDMClearingResumed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory without its write permission")
	}
	for _, restart := range []bool{true, false} {
		s, dir := liftedStore(t)
		people := filepath.Join(dir, peopleDir)
		if err := os.Chmod(people, 0o500); err != nil {
			t.Fatal(err)
		}
		install(t, s, personDoc(t, 2, policy.LockAll))
		if e := s.Effective("p1"); !reflect.DeepEqual(e.Camera, off(true)) {
			t.Fatalf("in force before the clearing %+v", e.Camera)
		}
		if !slices.Equal(s.people["p1"].Lifted, []string{"camera"}) {
			t.Fatal("the memory left the file")
		}
		relax := personDoc(t, 3, policy.LockPerson)
		// Not cleared yet: a relaxing document is refused rather than the
		// lift back.
		if _, err := s.InstallMDM(testAnchor, [][]byte{relax}, nil, time.Now()); err == nil {
			t.Fatal("relaxed before the clearing")
		}
		if err := os.Chmod(people, 0o700); err != nil {
			t.Fatal(err)
		}
		if restart {
			var err error
			if s, err = Open(dir); err != nil {
				t.Fatal(err)
			}
			if s.people["p1"].Lifted != nil {
				t.Fatal("not cleared at the start")
			}
		}
		install(t, s, relax)
		if e := s.Effective("p1"); !reflect.DeepEqual(e.Camera, off(true)) || !reflect.DeepEqual(e.WiFi, on(true)) {
			t.Fatalf("restart %v: %+v %+v", restart, e.Camera, e.WiFi)
		}
	}
}
