package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/tpmseal"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// cutState is what a cut leaves: the files, the counter and the rest of
// the TPM.
type cutState struct {
	files   map[string][]byte
	n       uint64
	tpm     fakeLockout
	counted bool
}

// cutCounter notes that state on both sides of each of its increments.
type cutCounter struct {
	fakeCounter
	dir  string
	tpm  *fakeLockout
	cuts []cutState
	// onCount is told each increment.
	onCount func()
}

func (c *cutCounter) note(counted bool) {
	s := cutState{files: map[string][]byte{}, n: c.value, tpm: *c.tpm, counted: counted}
	s.tpm.auth = bytes.Clone(c.tpm.auth)
	s.tpm.indexes = map[uint32]*fakeIndex{}
	for h, i := range c.tpm.indexes {
		s.tpm.indexes[h] = &fakeIndex{bytes.Clone(i.mark), bytes.Clone(i.auth), bytes.Clone(i.data)}
	}
	for _, name := range []string{"admin.json", "admin.json.next", "admin.json.initialized"} {
		if b, err := os.ReadFile(filepath.Join(c.dir, name)); err == nil {
			s.files[name] = b
		}
	}
	c.cuts = append(c.cuts, s)
}

func (c *cutCounter) Increment() (uint64, error) {
	c.note(false)
	if c.onCount != nil {
		c.onCount()
	}
	n, err := c.fakeCounter.Increment()
	c.note(true)
	return n, err
}

// A cut around the counter of the TPM, at every write of the administrator
// state while the code is set, changed, removed, drawn for the MDM or
// confirmed, leaves the code of before or the new one, reading what the
// TPM holds for its lockout (ARCHITECTURE.md 6.0.1 and 12.10).
func TestAdministratorCutWithLockout(t *testing.T) {
	const first, second = "first code", "second code"
	private, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	mdm := private.PublicKey().Bytes()
	open := func(dir string, c admin.Counter, tpm *fakeLockout) *adminRecovery {
		t.Helper()
		a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, &lockoutSealer{})
		if err != nil {
			t.Fatal(err)
		}
		k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
		k.lockout = &tpmLockout{tpm: tpm, changed: func() {}}
		k.tidyLockout()
		return k
	}
	drawn := func(k *adminRecovery) error {
		k.mdmKey = func() []byte { return mdm }
		k.used(first)
		return nil
	}
	for name, tc := range map[string]struct {
		before, do func(*adminRecovery) error
		// codes are those one of which must open; none allows no code.
		codes []string
		none  bool
	}{
		"set":     {nil, func(k *adminRecovery) error { return k.setCode("", first) }, []string{first}, true},
		"changed": {func(k *adminRecovery) error { return k.setCode("", first) }, func(k *adminRecovery) error { return k.setCode(first, second) }, []string{first, second}, false},
		"removed": {func(k *adminRecovery) error { return k.setCode("", first) }, func(k *adminRecovery) error { return k.setCode(first, "") }, []string{first}, true},
		"drawn":   {func(k *adminRecovery) error { return k.setCode("", first) }, drawn, []string{first}, false},
		"confirmed": {func(k *adminRecovery) error { k.setCode("", first); return drawn(k) }, func(k *adminRecovery) error {
			r, _ := k.administrator.Rotation()
			_, err := k.confirmCode(t.Context(), r.ID)
			return err
		}, []string{first, ""}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir, tpm := t.TempDir(), &fakeLockout{}
			c := &cutCounter{dir: dir, tpm: tpm}
			k := open(dir, c, tpm)
			if tc.before != nil {
				if err := tc.before(k); err != nil {
					t.Fatal(err)
				}
			}
			c.cuts = nil
			if err := tc.do(k); err != nil {
				t.Fatal(err)
			}
			if len(c.cuts) == 0 {
				t.Fatal("nothing counted")
			}
			for i, cut := range c.cuts {
				dir, tpm := t.TempDir(), &cut.tpm
				for name, b := range cut.files {
					if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				k := open(dir, &fakeCounter{value: cut.n}, tpm)
				a := k.administrator
				if !a.State().Protected {
					// An authorization is given after the code, emptied
					// before it goes: none without one.
					if !tc.none || len(tpm.auth) != 0 || len(tpm.indexes) != 0 {
						t.Fatalf("cut %d: no code, %d indexes", i, len(tpm.indexes))
					}
					continue
				}
				opened := ""
				for _, code := range tc.codes {
					if code != "" && a.Unlock(code) == nil {
						if opened != "" {
							t.Fatalf("cut %d: two codes open", i)
						}
						opened = code
					}
				}
				if opened == "" {
					// The code drawn, known of the MDM alone: its index is
					// the only one left, and holds the value of the TPM.
					last := i == len(c.cuts)-1
					if name != "confirmed" || !last || len(tpm.indexes) != 1 || k.lockout.counting() {
						t.Fatalf("cut %d: no code opens", i)
					}
					handle, ok, err := k.lockout.find(a.RecoveryPublic())
					if err != nil || !ok || !bytes.Equal(tpm.indexes[handle].data[:lockoutSize], tpm.auth) {
						t.Fatalf("cut %d: the value of the TPM lost: %v", i, err)
					}
					continue
				}
				k.lockout.take(a.RecoveryPublic(), opened)
				if len(tpm.auth) != lockoutSize || !bytes.Equal(kept(t, k, opened), tpm.auth) || tpm.wrong != 0 || tpm.indexWrong != 0 {
					t.Fatalf("cut %d: the value of the TPM lost to %q", i, opened)
				}
			}
		})
	}
}

// A wrong code is still counted after a cut chosen by who types it: before
// the counter goes up, the code was not checked; after, the try is kept.
func TestCutGivesNoTryBack(t *testing.T) {
	dir, tpm := t.TempDir(), &fakeLockout{}
	c := &cutCounter{dir: dir, tpm: tpm}
	sealer := &countingSealer{}
	a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, sealer)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode("first code"); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := a.Unlock("wrong code"); err == nil {
			t.Fatal("opened")
		}
	}
	c.cuts, sealer.checked = nil, 0
	c.onCount = func() {
		if sealer.checked != 0 {
			t.Error("checked before it counted")
		}
	}
	if err := a.Unlock("wrong code"); err == nil || sealer.checked != 1 {
		t.Fatalf("%d checks: %v", sealer.checked, err)
	}
	for _, cut := range c.cuts {
		dir := t.TempDir()
		for name, b := range cut.files {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), &fakeCounter{value: cut.n}, sealer)
		if err != nil {
			t.Fatal(err)
		}
		// The fifth wrong code makes the next wait.
		if waits := !a.State().RetryAfter.IsZero(); waits != cut.counted {
			t.Fatalf("counted %v, waits %v", cut.counted, waits)
		}
	}
}

type countingSealer struct {
	lockoutSealer
	checked int
}

func (s *countingSealer) Unseal(public, private, auth []byte) ([]byte, error) {
	s.checked++
	return s.lockoutSealer.Unseal(public, private, auth)
}

// cutLockout notes the state on both sides of what the TPM keeps for its
// lockout; mute, it does not tell its limit.
type cutLockout struct {
	*fakeLockout
	c    *cutCounter
	mute error
}

func (l *cutLockout) Lockout() (tpmseal.Lockout, error) {
	if l.mute != nil {
		return tpmseal.Lockout{}, l.mute
	}
	return l.fakeLockout.Lockout()
}

func (l *cutLockout) ChangeLockout(old, auth []byte) error {
	l.c.note(false)
	defer l.c.note(false)
	return l.fakeLockout.ChangeLockout(old, auth)
}

func (l *cutLockout) DefineIndex(handle uint32, mark, auth, data []byte) error {
	l.c.note(false)
	defer l.c.note(false)
	return l.fakeLockout.DefineIndex(handle, mark, auth, data)
}

func (l *cutLockout) UndefineIndex(handle uint32) error {
	l.c.note(false)
	defer l.c.note(false)
	return l.fakeLockout.UndefineIndex(handle)
}

// The mode opened on a managed computer whose TPM has no authorization of
// its lockout, a code drawn waiting for the MDM: whatever the cut or the
// refusal, the code of now opens and gets the authorization, and a code the
// MDM confirms opens too, reading what the TPM holds.
func TestLockoutSetWhileACodeWaits(t *testing.T) {
	const code = "first code"
	private, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	mdm := private.PublicKey().Bytes()
	open := func(dir string, c admin.Counter, tpm lockoutTPM) *adminRecovery {
		t.Helper()
		a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, &lockoutSealer{})
		if err != nil {
			t.Fatal(err)
		}
		k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
		k.lockout = &tpmLockout{tpm: tpm, changed: func() {}}
		k.mdmKey = func() []byte { return mdm }
		k.tidyLockout()
		return k
	}
	unlock := func(k *adminRecovery, code string) error {
		r := withRecoveryKey(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
			if err := k.administrator.Unlock(r.AdminCode); err != nil {
				return &agentv1.Response{Error: err.Error()}
			}
			return &agentv1.Response{}
		}, k)(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: code})
		if r.Error != "" {
			return errors.New(r.Error)
		}
		return nil
	}
	// opens unlocks by code, which then reads what the TPM holds.
	opens := func(name string, k *adminRecovery, tpm *fakeLockout, code string) {
		t.Helper()
		if err := unlock(k, code); err != nil {
			t.Fatalf("%s: %q: %v", name, code, err)
		}
		if len(tpm.auth) != lockoutSize || !bytes.Equal(kept(t, k, code), tpm.auth) || tpm.indexWrong != 0 || tpm.wrong != 0 {
			t.Fatalf("%s: the value of the TPM lost to %q", name, code)
		}
	}
	// waiting is a code set, one drawn, the TPM without authorization.
	waiting := func() (*adminRecovery, *cutCounter, *cutLockout, admin.Rotation) {
		t.Helper()
		dir, tpm := t.TempDir(), &fakeLockout{}
		c := &cutCounter{dir: dir, tpm: tpm}
		l := &cutLockout{fakeLockout: tpm, c: c}
		k := open(dir, c, l)
		tpm.fail = errors.New("cut")
		if err := k.setCode("", code); err != nil {
			t.Fatal(err)
		}
		r, ok := k.administrator.Rotation()
		if !ok || len(tpm.auth) != 0 {
			t.Fatal("not the state wanted")
		}
		k.administrator.Lock()
		c.cuts = nil
		return k, c, l, r
	}

	k, c, l, dropped := waiting()
	opens("no cut", k, l.fakeLockout, code)
	between := 0
	for i, cut := range c.cuts {
		// The TPM is given its authorization with no code waiting, its
		// drop already durable.
		for _, confirmed := range []bool{false, true} {
			dir, tpm := t.TempDir(), &fakeLockout{}
			*tpm = cut.tpm
			tpm.indexes = map[uint32]*fakeIndex{}
			for h, index := range cut.tpm.indexes {
				tpm.indexes[h] = &fakeIndex{bytes.Clone(index.mark), bytes.Clone(index.auth), bytes.Clone(index.data)}
			}
			for name, b := range cut.files {
				if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			k := open(dir, &fakeCounter{value: cut.n}, tpm)
			r, ok := k.administrator.Rotation()
			if !ok {
				if len(tpm.auth) == 0 {
					between++
				}
				// Confirmed late, a code dropped changes nothing.
				if done, err := k.confirmCode(t.Context(), dropped.ID); done || err != nil {
					t.Fatalf("cut %d: dropped code confirmed: %v", i, err)
				}
			}
			name, now := "cut", code
			if confirmed && ok {
				next, err := orgfile.OpenAdministratorCode(private, r.ID, r.Sealed)
				if err != nil {
					t.Fatal(err)
				}
				if done, err := k.confirmCode(t.Context(), r.ID); !done || err != nil {
					t.Fatalf("cut %d: not confirmed: %v", i, err)
				}
				name, now = "cut then confirmed", string(next)
				if unlock(k, code) == nil {
					t.Fatalf("cut %d: the code of before still opens", i)
				}
			}
			opens(name, k, tpm, now)
		}
	}
	if between == 0 {
		t.Fatal("no cut between the drop and the authorization")
	}

	// The TPM failing at each step.
	for name, fail := range map[string]func(*cutCounter, *cutLockout){
		"limit not read":  func(_ *cutCounter, l *cutLockout) { l.mute = os.ErrDeadlineExceeded },
		"index not made":  func(_ *cutCounter, l *cutLockout) { l.defineFail = os.ErrDeadlineExceeded },
		"value not taken": func(_ *cutCounter, l *cutLockout) { l.fail = os.ErrDeadlineExceeded },
		"drop not counted": func(c *cutCounter, _ *cutLockout) {
			// After the two writes of the right code.
			n := 0
			c.onCount = func() {
				if n++; n == 3 {
					c.fail = os.ErrDeadlineExceeded
				}
			}
		},
	} {
		k, c, l, _ := waiting()
		tpm := l.fakeLockout
		fail(c, l)
		if err := unlock(k, code); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(tpm.auth) != 0 {
			t.Fatalf("%s: authorization set", name)
		}
		c.fail, c.onCount, l.mute = nil, nil, nil
		k = open(c.dir, c, l)
		r, ok := k.administrator.Rotation()
		if !ok {
			t.Fatalf("%s: no code drawn", name)
		}
		next, err := orgfile.OpenAdministratorCode(private, r.ID, r.Sealed)
		if err != nil {
			t.Fatal(err)
		}
		opens(name, k, tpm, code)
		if done, err := k.confirmCode(t.Context(), r.ID); done || err != nil {
			t.Fatalf("%s: code without the value confirmed: %v", name, err)
		}
		if unlock(k, string(next)) == nil {
			t.Fatalf("%s: a code dropped opens", name)
		}
		// The one drawn in its place is confirmed, and reads the value.
		r, _ = k.administrator.Rotation()
		if next, err = orgfile.OpenAdministratorCode(private, r.ID, r.Sealed); err != nil {
			t.Fatal(err)
		}
		if done, err := k.confirmCode(t.Context(), r.ID); !done || err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		opens(name+", confirmed", k, tpm, string(next))
	}
}
