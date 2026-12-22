package policystore

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// personLocks is the MDM's policy of person, the camera and the Wi-Fi off,
// with locks.
func personLocks(t *testing.T, person string, revision uint64, locks map[string]policy.Lock) []byte {
	return signed(t, policy.MDMPerson, person, revision, locks, policy.Policy{Camera: off(false), WiFi: off(false)})
}

// Locked for everyone, the setting is to clear for the person at the next
// opening of her vault, relaxed meanwhile too, after a restart too; locked
// for the person, or for another, not.
func TestOwnChoicesRecorded(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	install(t, s, personLocks(t, "p1", 1, map[string]policy.Lock{"camera": policy.LockPerson}),
		personLocks(t, "p2", 1, nil))
	if got := s.OwnChoicesToClear("p1"); got != nil {
		t.Fatalf("locked for the person: %v", got)
	}
	install(t, s, personLocks(t, "p1", 2, map[string]policy.Lock{"camera": policy.LockAll}))
	// Relaxed before the vault opened: still to clear.
	install(t, s, personLocks(t, "p1", 3, nil))
	if got := s.OwnChoicesToClear("p1"); !slices.Equal(got, []string{"camera"}) {
		t.Fatalf("p1 %v", got)
	}
	if got := s.OwnChoicesToClear("p2"); got != nil {
		t.Fatalf("p2 %v", got)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.OwnChoicesToClear("p1"); !slices.Equal(got, []string{"camera"}) {
		t.Fatalf("after restart %v", got)
	}
}

// Cleared, the list is dropped but for what came meanwhile; a setting
// still locked for everyone is not added again by the next document.
func TestOwnChoicesCleared(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	install(t, s, personLocks(t, "p1", 1, map[string]policy.Lock{"camera": policy.LockAll}))
	keys := s.OwnChoicesToClear("p1")
	install(t, s, personLocks(t, "p1", 2, map[string]policy.Lock{"camera": policy.LockAll, "wifi": policy.LockAll}))
	if err := s.OwnChoicesCleared("p1", keys); err != nil {
		t.Fatal(err)
	}
	if got := s.OwnChoicesToClear("p1"); !slices.Equal(got, []string{"wifi"}) {
		t.Fatalf("meanwhile %v", got)
	}
	if err := s.OwnChoicesCleared("p1", []string{"wifi"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ownChoicesFile)); !os.IsNotExist(err) {
		t.Fatalf("file left: %v", err)
	}
	install(t, s, personLocks(t, "p1", 3, map[string]policy.Lock{"camera": policy.LockAll, "wifi": policy.LockAll, "usb": policy.LockPerson}))
	if got := s.OwnChoicesToClear("p1"); got != nil {
		t.Fatalf("again %v", got)
	}
}

// A document refused records nothing; one that cannot record is refused.
func TestOwnChoicesRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory without its write permission")
	}
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	install(t, s, personLocks(t, "p1", 2, nil))
	if _, err := s.InstallMDM(testAnchor, [][]byte{personLocks(t, "p1", 1, map[string]policy.Lock{"camera": policy.LockAll})}, nil, time.Now()); err == nil {
		t.Fatal("older revision installed")
	}
	if got := s.OwnChoicesToClear("p1"); got != nil {
		t.Fatalf("refused recorded %v", got)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if _, err := s.InstallMDM(testAnchor, [][]byte{personLocks(t, "p1", 3, map[string]policy.Lock{"camera": policy.LockAll})}, nil, time.Now()); err == nil {
		t.Fatal("installed without its record")
	}
	if e := s.Effective("p1"); e.Locked["camera"] == policy.LockAll {
		t.Fatal("lock in force without its record")
	}
}
