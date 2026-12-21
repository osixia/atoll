package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeCounter struct {
	value uint64
	fail  error
}

func (c *fakeCounter) Read() (uint64, error) { return c.value, c.fail }
func (c *fakeCounter) Increment() (uint64, error) {
	if c.fail != nil {
		return 0, c.fail
	}
	c.value++
	return c.value, nil
}

// The wrong tries are kept across the starts of osixia-atoll-agent, for each person;
// the right one forgets those of the person alone.
func TestTriesKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tries.json")
	s := openTries(path, nil)
	for range 3 {
		s.Wrong("aaaa")
	}
	s.Wrong("bbbb")
	again := openTries(path, nil)
	if again.Refused("aaaa") != 3 || again.Refused("bbbb") != 1 {
		t.Fatalf("kept: %v", again.f.Refused)
	}
	again.Right("aaaa")
	if openTries(path, nil).Refused("aaaa") != 0 || openTries(path, nil).Refused("bbbb") != 1 {
		t.Fatal("the right one forgot another")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
	// Changed or broken: every person waits, rather than start from none.
	for _, bad := range []string{`{`, `{"version":1,"refused":{"../x":1}}`, `{"version":1,"refused":{"aaaa":-1}}`, `{"version":2}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if n := openTries(path, nil).Refused("cccc"); n < vaultFreeTries {
			t.Errorf("%s: %d", bad, n)
		}
	}
}

// With the counter of the TPM: the tries it counted past the file, by a
// cut or an older copy put back, are added to every person, never taken
// away; a file emptied leaves every person waiting.
func TestTriesCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tries.json")
	c := &fakeCounter{}
	s := openTries(path, c)
	s.Wrong("aaaa")
	s.Wrong("bbbb")
	older, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		s.Wrong("aaaa")
	}
	// The copy of before put back: the counter remembers.
	if err := os.WriteFile(path, older, 0o600); err != nil {
		t.Fatal(err)
	}
	back := openTries(path, c)
	if a, b := back.Refused("aaaa"), back.Refused("bbbb"); a < 5 || b < 5 {
		t.Fatalf("an older copy took tries away: %d %d", a, b)
	}
	// Emptied: every person waits.
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.value++
	if n := openTries(path, c).Refused("cccc"); n < vaultFreeTries {
		t.Fatalf("emptied: %d", n)
	}
	// Below the file: removed and defined again, every person waits.
	s = openTries(filepath.Join(t.TempDir(), "tries.json"), c)
	s.Wrong("aaaa")
	c.value = 0
	if n := s.Refused("dddd"); n < vaultFreeTries {
		t.Fatalf("counter below the file: %d", n)
	}
	// The TPM failing: still counted, and every person waits, the tries
	// it could not count possibly lost with the file.
	c.fail = errors.New("no TPM")
	s = openTries(filepath.Join(t.TempDir(), "tries.json"), c)
	s.Wrong("aaaa")
	if n := s.Refused("aaaa"); n <= vaultFreeTries {
		t.Fatalf("counted without the TPM: %d", n)
	}
	if n := s.Refused("bbbb"); n < vaultFreeTries {
		t.Fatalf("another person, the TPM failing: %d", n)
	}
}

// The counter of the TPM unavailable at the start: a file it counted, or a
// TPM there, makes every person wait; neither, the file alone.
func TestTriesCounterUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tries.json")
	s := openTries(path, &fakeCounter{value: 3})
	s.Wrong("aaaa")
	s.Right("aaaa")
	s = openTries(path, nil)
	s.CounterUnavailable(false)
	if a, b := s.Refused("aaaa"), s.Refused("bbbb"); a < vaultFreeTries || b < vaultFreeTries {
		t.Fatalf("counted by the TPM, then without it: %d %d", a, b)
	}
	if n := openTries(path, nil).Refused("aaaa"); n < vaultFreeTries {
		t.Fatalf("not kept: %d", n)
	}
	s = openTries(filepath.Join(t.TempDir(), "tries.json"), nil)
	s.CounterUnavailable(true)
	if n := s.Refused("aaaa"); n < vaultFreeTries {
		t.Fatalf("a TPM there, without the counter: %d", n)
	}
	s = openTries(filepath.Join(t.TempDir(), "tries.json"), nil)
	s.CounterUnavailable(false)
	if n := s.Refused("aaaa"); n != 0 {
		t.Fatalf("no TPM, never counted: %d", n)
	}
}

// A try given back leaves the counter of the TPM as it is, the file one
// less, a later start finding nothing missed.
func TestTriesGiveBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tries.json")
	c := &fakeCounter{}
	s := openTries(path, c)
	s.Wrong("aaaa")
	s.Wrong("aaaa")
	s.GiveBack("aaaa")
	if n := openTries(path, c).Refused("aaaa"); n != 1 || c.value != 2 {
		t.Fatalf("given back: %d, counter %d", n, c.value)
	}
}

// After a restart with tries past the free ones, the next try waits again,
// whatever the clock said before.
func TestVaultTriesAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tries.json")
	v, _, _ := testVaults(t)
	v.tries = openTries(path, nil)
	ctx := context.Background()
	for range vaultFreeTries {
		if err := v.Open(ctx, "wrong"); !errors.Is(err, errVaultWrong) {
			t.Fatalf("wrong: %v", err)
		}
	}
	restarted, _, _ := testVaults(t)
	restarted.tries = openTries(path, nil)
	if err := restarted.Open(ctx, "right secret"); !errors.Is(err, errVaultWait) {
		t.Fatalf("the tries given back by a restart: %v", err)
	}
}

// A restored file that mentions Alice but not Bob cannot give Bob his
// attempts back. Successful authentication clears only that person's debt,
// and neither catch-up nor a second restart erases anyone else's penalty.
func TestTriesRestoreAbsentPersonAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tries.json")
	c := &fakeCounter{}
	s := openTries(path, c)
	s.Wrong("aaaa")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		s.Wrong("bbbb")
	}
	os.WriteFile(path, old, 0o600)
	s = openTries(path, c)
	if n := s.Refused("bbbb"); n != 8 {
		t.Fatalf("absent person's debt: %d", n)
	}
	s = openTries(path, c)
	if n := s.Refused("bbbb"); n != 8 {
		t.Fatalf("restart erased debt: %d", n)
	}
	s.Right("aaaa")
	s = openTries(path, c)
	if s.Refused("aaaa") != 0 || s.Refused("bbbb") != 8 {
		t.Fatal("one person's success cleared another's penalty")
	}
	s.Wrong("bbbb")
	if n := openTries(path, c).Refused("bbbb"); n != 9 {
		t.Fatalf("next wrong try: %d", n)
	}
}
func TestTriesCounterResetPenaltySurvives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tries.json")
	c := &fakeCounter{value: 15}
	s := openTries(path, c)
	s.Wrong("aaaa")
	c.value = 0
	for range 3 {
		s = openTries(path, c)
		if s.Refused("aaaa") < vaultFreeTries || s.Refused("bbbb") < vaultFreeTries {
			t.Fatal("counter reset penalty forgotten")
		}
	}
	s.Right("aaaa")
	s = openTries(path, c)
	if s.Refused("aaaa") != 0 || s.Refused("bbbb") < vaultFreeTries {
		t.Fatal("reset exemption not personal")
	}
}
