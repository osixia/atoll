package policystore

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

func imposing(images map[string]string) policy.Policy {
	p := policy.Policy{Islets: map[string]policy.Islet{}}
	for key, image := range images {
		p.Islets[key] = policy.Islet{Image: image, Installed: &policy.Setting[bool]{Value: true, Imposed: true}}
	}
	return p
}

// follow keeps what the store tells, and what it takes back.
func follow(s *Store) (told *[]PresenceChange, undone *int, refuse *error) {
	told, undone, refuse = new([]PresenceChange), new(int), new(error)
	s.OnPresenceLifted(func(c PresenceChange) (func(), error) {
		if *refuse != nil {
			return nil, *refuse
		}
		*told = append(*told, c)
		return func() { *undone++ }, nil
	})
	return told, undone, refuse
}

// Only a policy that no longer imposes an islet tells it: not another image
// or name under the same key, a setting beside, the same policy
// again, a person removed nor a restart.
func TestPresenceLifted(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	told, undone, refuse := follow(s)
	set := func(p policy.Policy) {
		t.Helper()
		if _, err := s.Set("p1", p); err != nil {
			t.Fatal(err)
		}
	}
	both := map[string]string{"travail": "osixia/debian", "web": "osixia/internet"}
	set(imposing(both))
	set(imposing(map[string]string{"travail": "osixia/ubuntu", "web": "osixia/internet"}))
	renamed := imposing(both)
	entry := renamed.Islets["travail"]
	entry.Name, entry.Tag = &policy.Setting[string]{Value: "Bureau", Imposed: true}, "13"
	renamed.Islets["travail"] = entry
	set(renamed)
	set(renamed)
	set(imposing(both))
	if _, err := s.UpdateLocal("p1", func(p *policy.Policy) bool { p.IsletFilesDisabled = true; return true }); err != nil {
		t.Fatal(err)
	}
	if len(*told) != 0 {
		t.Fatalf("told %+v", *told)
	}
	// Refused, nothing is written.
	*refuse = errors.New("not confirmed")
	if _, err := s.Set("p1", imposing(map[string]string{"web": "osixia/internet"})); err == nil || !s.Effective("p1").RequiresKey("travail") {
		t.Fatalf("written although refused: %v", err)
	}
	*refuse = nil
	// Not valid, it is not told.
	if _, err := s.Set("p1", policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "?"}}}); err == nil || len(*told) != 0 {
		t.Fatalf("invalid: %v, %+v", err, *told)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s = again
	told, undone, _ = follow(s)
	if len(*told) != 0 {
		t.Fatal("a restart told")
	}
	proposed := imposing(both)
	proposed.Islets["travail"] = policy.Islet{Image: "osixia/debian", Installed: &policy.Setting[bool]{Value: true}}
	if _, err := s.SetConfirmed("p1", proposed); err != nil {
		t.Fatal(err)
	}
	if len(*told) != 1 || (*told)[0].Person != "p1" || !slices.Equal((*told)[0].Lifted, []string{"travail"}) || (*told)[0].Organization || !(*told)[0].Confirmed || *undone != 0 {
		t.Fatalf("told %+v, undone %d", *told, *undone)
	}
	if err := s.Remove("p1"); err != nil || len(*told) != 1 {
		t.Fatalf("a person removed told: %v, %+v", err, *told)
	}
}

// A policy that could not be written takes back what it told.
func TestPresenceLiftedNotWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set("p1", imposing(map[string]string{"travail": "osixia/debian"})); err != nil {
		t.Fatal(err)
	}
	told, undone, _ := follow(s)
	people := filepath.Join(dir, peopleDir)
	if err := os.Chmod(people, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(people, 0o700)
	if _, err := s.Set("p1", policy.Policy{}); err == nil || len(*told) != 1 || *undone != 1 || !s.Effective("p1").RequiresKey("travail") {
		t.Fatalf("%v, told %d, undone %d", err, len(*told), *undone)
	}
}

// The MDM lifts it for the person of its document, whoever is there; a
// document it refuses, older or not valid, tells nothing.
func TestPresenceLiftedByMDM(t *testing.T) {
	s, _ := managedStore(t)
	told, undone, _ := follow(s)
	install := func(raw ...[]byte) error {
		_, err := s.InstallMDM(testAnchor, raw, nil, time.Now())
		return err
	}
	if err := install(signed(t, policy.MDMPerson, "p2", 10, map[string]policy.Lock{"islets": policy.LockPerson}, imposing(map[string]string{"travail": "osixia/debian"}))); err != nil {
		t.Fatal(err)
	}
	if err := install(signed(t, policy.MDMPerson, "p2", 9, nil, policy.Policy{})); err == nil || len(*told) != 0 {
		t.Fatalf("an older document: %v, %+v", err, *told)
	}
	if err := install(signed(t, policy.MDMPerson, "p2", 11, map[string]policy.Lock{"isletChanges": policy.LockPerson}, policy.Policy{IsletChanges: off(false)}), []byte("?")); err == nil || len(*told) != 0 {
		t.Fatalf("a document beside a bad one: %v, %+v", err, *told)
	}
	if err := install(signed(t, policy.MDMPerson, "p2", 11, map[string]policy.Lock{"isletChanges": policy.LockPerson}, policy.Policy{IsletChanges: off(false)})); err != nil {
		t.Fatal(err)
	}
	if len(*told) != 1 || (*told)[0].Person != "p2" || !(*told)[0].Organization || !(*told)[0].Confirmed || !(*told)[0].Next.IsletChangesRefused() || *undone != 0 {
		t.Fatalf("told %+v", *told)
	}
}

func forbidding(key, image string) policy.Policy {
	return policy.Policy{Islets: map[string]policy.Islet{key: {Image: image, Installed: &policy.Setting[bool]{Value: false, Imposed: true}}}}
}

// A policy that now refuses an islet tells it once, with its image: not one
// that proposes it off, closes additions, nor a restart.
func TestPresenceForbidden(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	told, _, _ := follow(s)
	proposed := policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "osixia/debian", Installed: &policy.Setting[bool]{Value: false}}}}
	for _, p := range []policy.Policy{proposed, {IsletChanges: off(false)}} {
		if _, err := s.Set("p1", p); err != nil || len(*told) != 0 {
			t.Fatalf("%v, told %+v", err, *told)
		}
	}
	forbidden := forbidding("travail", "osixia/debian")
	if _, err := s.Set("p1", forbidden); err != nil || len(*told) != 1 ||
		!slices.Equal((*told)[0].Forbidden, []policy.Named{{Key: "travail", Image: "osixia/debian"}}) || len((*told)[0].Lifted) != 0 {
		t.Fatalf("%v, told %+v", err, *told)
	}
	forbidden.IsletFilesDisabled = true
	if _, err := s.Set("p1", forbidden); err != nil || len(*told) != 1 {
		t.Fatalf("told again: %v, %+v", err, *told)
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	if told, _, _ = follow(s); len(*told) != 0 {
		t.Fatal("a restart told")
	}
}

// The MDM refuses one it imposed: told once, by the organization.
func TestPresenceForbiddenByMDM(t *testing.T) {
	s, _ := managedStore(t)
	if _, err := s.Set("p2", forbidding("web", "osixia/internet")); err != nil {
		t.Fatal(err)
	}
	islets := map[string]policy.Lock{"islets": policy.LockAll}
	install := func(revision uint64, locks map[string]policy.Lock, p policy.Policy) []PresenceChange {
		t.Helper()
		told, _, _ := follow(s)
		if _, err := s.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMPerson, "p2", revision, locks, p)}, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		return *told
	}
	install(20, islets, imposing(map[string]string{"web": "osixia/internet"}))
	if told := install(21, islets, forbidding("web", "osixia/internet")); len(told) != 1 || len(told[0].Forbidden) != 1 || !told[0].Organization {
		t.Fatalf("told %+v", told)
	}
}

// A refusal of the administrator never comes back once the MDM locked the
// islets for everyone: cleared then, it withdraws nothing when the MDM
// gives up its rule, and the islet is only no longer imposed.
func TestPresenceForbiddenCleared(t *testing.T) {
	s, _ := managedStore(t)
	if _, err := s.Set("p2", forbidding("web", "osixia/internet")); err != nil {
		t.Fatal(err)
	}
	install := func(revision uint64, locks map[string]policy.Lock, p policy.Policy) {
		t.Helper()
		if _, err := s.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMPerson, "p2", revision, locks, p)}, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	install(20, map[string]policy.Lock{"islets": policy.LockAll}, imposing(map[string]string{"web": "osixia/internet"}))
	told, _, _ := follow(s)
	install(21, nil, policy.Policy{})
	if len(*told) != 1 || len((*told)[0].Lifted) != 1 || len((*told)[0].Forbidden) != 0 {
		t.Fatalf("told %+v", *told)
	}
}

func TestWithPresenceHoldsPolicyLock(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("mark not saved")
	err = s.WithPresence("p1", func(policy.Policy) error {
		if s.mu.TryLock() {
			s.mu.Unlock()
			t.Fatal("a policy could change while settling a withdrawal")
		}
		return failed
	})
	if !errors.Is(err, failed) || !s.mu.TryLock() {
		t.Fatalf("failed check lost its error or kept the lock: %v", err)
	}
	s.mu.Unlock()
}
