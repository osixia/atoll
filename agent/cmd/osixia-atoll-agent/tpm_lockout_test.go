package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// fakeIndex is an NV index of the TPM.
type fakeIndex struct{ mark, auth, data []byte }

// fakeLockout is the lockout of a TPM: its authorization, the calls a
// wrong one would have cost, and those that went to it; and its NV indexes.
type fakeLockout struct {
	auth []byte
	// forbidden: the clear of the TPM; forbidFail makes its ban fail.
	forbidden  bool
	forbidFail error
	wrong      int
	calls      int
	waiting    bool
	failures   uint32
	// fail makes the next change of the authorization fail, as a cut.
	fail error
	// indexes; indexWrong counts their wrong authorizations, refused by the
	// TPM as any wrong value; defineFail and undefineFail make the next
	// making or removal of one fail.
	indexes                  map[uint32]*fakeIndex
	indexWrong               int
	defineFail, undefineFail error
	// locked refuses the indexes as a TPM that waits after too many wrong
	// values, before it lets one more be tried.
	locked bool
}

func (f *fakeLockout) Lockout() (tpmseal.Lockout, error) {
	return tpmseal.Lockout{Protected: len(f.auth) > 0, Waiting: f.waiting, Failures: f.failures, MaxTries: 10, Interval: 600}, nil
}

func (f *fakeLockout) LockoutParameters(auth []byte, _, _, _ uint32) error {
	f.calls++
	if !bytes.Equal(auth, f.auth) {
		f.wrong++
		return tpmseal.ErrAuth
	}
	return nil
}

func (f *fakeLockout) LockoutReset(auth []byte) error {
	f.calls++
	if !bytes.Equal(auth, f.auth) {
		f.wrong++
		return tpmseal.ErrAuth
	}
	f.waiting, f.failures = false, 0
	return nil
}

func (f *fakeLockout) ClearForbidden() (bool, error) { return f.forbidden, nil }

func (f *fakeLockout) ForbidClear(auth []byte) error {
	f.calls++
	if err := f.forbidFail; err != nil {
		f.forbidFail = nil
		return err
	}
	if !bytes.Equal(auth, f.auth) {
		f.wrong++
		return tpmseal.ErrAuth
	}
	f.forbidden = true
	return nil
}

func (f *fakeLockout) ChangeLockout(old, auth []byte) error {
	f.calls++
	if err := f.fail; err != nil {
		f.fail = nil
		return err
	}
	if !bytes.Equal(old, f.auth) {
		f.wrong++
		return tpmseal.ErrAuth
	}
	f.auth = bytes.Clone(auth)
	return nil
}

func (f *fakeLockout) IndexMark(handle uint32) ([]byte, error) {
	if i := f.indexes[handle]; i != nil {
		return bytes.Clone(i.mark), nil
	}
	return nil, nil
}

func (f *fakeLockout) DefineIndex(handle uint32, mark, auth, data []byte) error {
	if err := f.defineFail; err != nil {
		f.defineFail = nil
		return err
	}
	if f.indexes == nil {
		f.indexes = map[uint32]*fakeIndex{}
	}
	f.indexes[handle] = &fakeIndex{bytes.Clone(mark), bytes.Clone(auth), bytes.Clone(data)}
	return nil
}

func (f *fakeLockout) index(handle uint32, auth []byte) (*fakeIndex, error) {
	i := f.indexes[handle]
	switch {
	case i == nil:
		return nil, errors.New("no index")
	case f.locked:
		return nil, tpmseal.ErrLockout
	case !bytes.Equal(auth, i.auth):
		f.indexWrong++
		return nil, tpmseal.ErrAuth
	}
	return i, nil
}

func (f *fakeLockout) WriteIndex(handle uint32, auth, data []byte) error {
	i, err := f.index(handle, auth)
	if err == nil {
		i.data = bytes.Clone(data)
	}
	return err
}

func (f *fakeLockout) ReadIndex(handle uint32, auth []byte) ([]byte, error) {
	i, err := f.index(handle, auth)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(i.data), nil
}

func (f *fakeLockout) UndefineIndex(handle uint32) error {
	if err := f.undefineFail; err != nil {
		f.undefineFail = nil
		return err
	}
	delete(f.indexes, handle)
	return nil
}

// lockoutSealer seals in memory, its object the data and the
// authorization; waiting, it refuses all as a TPM after too many wrong
// values.
type lockoutSealer struct{ waiting bool }

func (s *lockoutSealer) Seal(data, auth []byte) ([]byte, []byte, error) {
	return bytes.Clone(data), bytes.Clone(auth), nil
}

func (s *lockoutSealer) Unseal(public, private, auth []byte) ([]byte, error) {
	if s.waiting {
		return nil, tpmseal.ErrLockout
	}
	if !bytes.Equal(private, auth) {
		return nil, tpmseal.ErrAuth
	}
	return bytes.Clone(public), nil
}

// lockoutAdmin is an administrator in dir with the lockout of tpm.
func lockoutAdmin(t *testing.T, dir string, tpm *fakeLockout, sealer ...*lockoutSealer) (*adminRecovery, *int) {
	t.Helper()
	var a *admin.Admin
	var err error
	if len(sealer) > 0 {
		a, err = admin.Open(filepath.Join(dir, "admin.json"), sealer[0])
	} else {
		a, err = admin.Open(filepath.Join(dir, "admin.json"))
	}
	if err != nil {
		t.Fatal(err)
	}
	k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
	changed := 0
	k.lockout = &tpmLockout{tpm: tpm, changed: func() { changed++ }}
	return k, &changed
}

// kept is the authorization the TPM keeps for the administrator, read by
// code.
func kept(t *testing.T, k *adminRecovery, code string) []byte {
	t.Helper()
	auth, err := k.lockout.open(k.administrator.RecoveryPublic(), code)
	if err != nil {
		t.Fatalf("kept authorization: %v", err)
	}
	return auth
}

func TestLockoutFollowsAdminCode(t *testing.T) {
	dir := t.TempDir()
	tpm := &fakeLockout{}
	k, changed := lockoutAdmin(t, dir, tpm)
	if err := k.setCode("", "first code"); err != nil {
		t.Fatal(err)
	}
	// A random value, kept by the TPM in one index, none of it drawn from
	// the code, nothing of it in the file.
	plain := sha256.Sum256([]byte("first code"))
	if len(tpm.auth) != 32 || bytes.Equal(tpm.auth, plain[:]) || bytes.Equal(tpm.auth, lockoutIndexAuth("first code")) || *changed != 1 || len(tpm.indexes) != 1 {
		t.Fatalf("set: %x, %d changed, %d indexes", tpm.auth, *changed, len(tpm.indexes))
	}
	if !bytes.Equal(kept(t, k, "first code"), tpm.auth) {
		t.Fatal("not the one kept")
	}
	state, err := os.ReadFile(filepath.Join(dir, "admin.json"))
	if err != nil || bytes.Contains(state, tpm.auth) || bytes.Contains(state, []byte(`"lockout"`)) {
		t.Fatalf("kept in the file: %v", err)
	}
	// Another computer, another value.
	other := &fakeLockout{}
	k2, _ := lockoutAdmin(t, t.TempDir(), other)
	if err := k2.setCode("", "first code"); err != nil || bytes.Equal(other.auth, tpm.auth) {
		t.Fatalf("the same value twice: %v", err)
	}
	// A change of the code draws another value, given to the TPM in place
	// of the one of before, kept under the new code alone.
	first := bytes.Clone(tpm.auth)
	public := k.administrator.RecoveryPublic()
	if err := k.setCode("first code", "second code"); err != nil {
		t.Fatal(err)
	}
	second := bytes.Clone(tpm.auth)
	if len(second) != 32 || bytes.Equal(second, first) || tpm.wrong != 0 || len(tpm.indexes) != 1 || !bytes.Equal(kept(t, k, "second code"), second) {
		t.Fatal("the lockout not changed with the code")
	}
	if _, err := k.lockout.open(public, "first code"); !errors.Is(err, errLockoutNotKept) {
		t.Fatalf("kept for the code of before: %v", err)
	}
	// Reopened from the file: the new value.
	k, _ = lockoutAdmin(t, dir, tpm)
	if !bytes.Equal(kept(t, k, "second code"), second) {
		t.Fatal("not kept")
	}
	// Vaults rely on it: the code may not go, the lockout stays.
	vaults := filepath.Join(dir, "vaults")
	if err := os.MkdirAll(vaults, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaults, "p1.luks"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.administrator.Unlock("second code"); err != nil {
		t.Fatal(err)
	}
	if err := k.setCode("second code", ""); !errors.Is(err, errRecoveryKept) || len(tpm.auth) == 0 {
		t.Fatalf("removed with vaults: %v", err)
	}
	// A wrong code never reaches the TPM.
	os.Remove(filepath.Join(vaults, "p1.luks"))
	calls := tpm.calls
	if err := k.setCode("wrong code", ""); !errors.Is(err, admin.ErrWrong) || tpm.calls != calls {
		t.Fatalf("removed by a wrong code: %v", err)
	}
	if err := k.setCode("second code", ""); err != nil {
		t.Fatal(err)
	}
	if len(tpm.auth) != 0 || tpm.wrong != 0 || len(tpm.indexes) != 0 || tpm.indexWrong != 0 {
		t.Fatalf("removed: %x, %d wrong, %d indexes", tpm.auth, tpm.wrong, len(tpm.indexes))
	}
}

// An old copy of agent/admin.json put back, or one that never knew the
// value, does not lose it: the TPM keeps it for the code.
func TestLockoutKeptWithOldFile(t *testing.T) {
	dir := t.TempDir()
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, dir, tpm)
	// Set the code, the TPM not reached: the file of before the value.
	tpm.fail = errors.New("cut")
	if err := k.setCode("", "the code!"); err != nil || k.lockout.held() {
		t.Fatalf("not the state of the cut: %v", err)
	}
	path := filepath.Join(dir, "admin.json")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k.lockout.take(k.administrator.RecoveryPublic(), "the code!")
	if !k.lockout.held() {
		t.Fatal("not set at the next check")
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	k, _ = lockoutAdmin(t, dir, tpm)
	k.tidyLockout()
	tpm.waiting, tpm.failures = true, 10
	if err := k.endWait(context.Background(), "the code!", "", nil); err != nil || tpm.waiting || tpm.wrong != 0 {
		t.Fatalf("not ended with the file of before: %v", err)
	}
}

// The value opens only after the code is checked, counted as any, and
// not while the TPM waits.
func TestLockoutOpensAfterCheck(t *testing.T) {
	sealer := &lockoutSealer{}
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, t.TempDir(), tpm, sealer)
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	tpm.waiting = true
	if err := k.endWait(context.Background(), "not the code", "", nil); !errors.Is(err, admin.ErrWrong) || tpm.indexWrong != 0 {
		t.Fatalf("read by a wrong code: %v", err)
	}
	sealer.waiting = true
	if err := k.endWait(context.Background(), "the code!", "", nil); !errors.Is(err, admin.ErrTPMWait) || !tpm.waiting || tpm.wrong != 0 {
		t.Fatalf("ended while the code could not be checked: %v", err)
	}
	// The code checked, the index refused all the same, as the TPM waits
	// again: said as a wait.
	sealer.waiting, tpm.locked = false, true
	if err := k.endWait(context.Background(), "the code!", "", nil); !errors.Is(err, admin.ErrTPMWait) || !tpm.waiting || tpm.wrong != 0 {
		t.Fatalf("ended while the index waits: %v", err)
	}
	// One more value let: the code checked, the count cleared.
	tpm.locked = false
	if err := k.endWait(context.Background(), "the code!", "", nil); err != nil || tpm.waiting || tpm.wrong != 0 || tpm.indexWrong != 0 {
		t.Fatalf("not ended: %v", err)
	}
}

// A cut between the index and the TPM leaves them agreeing, or gives the
// lockout a new value at the next check.
func TestLockoutAfterCut(t *testing.T) {
	dir := t.TempDir()
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, dir, tpm)
	// Set: the index written, the TPM not.
	tpm.fail = errors.New("cut")
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	if len(tpm.auth) != 0 || len(tpm.indexes) != 1 {
		t.Fatal("not the state of the cut")
	}
	k, _ = lockoutAdmin(t, dir, tpm)
	k.lockout.take(k.administrator.RecoveryPublic(), "the code!")
	if len(tpm.auth) != 32 || len(tpm.indexes) != 1 || !bytes.Equal(kept(t, k, "the code!"), tpm.auth) {
		t.Fatal("not set again, or not the one kept")
	}
	// Removal: the TPM emptied, the file not (cut before it).
	if err := k.lockout.remove(k.administrator.RecoveryPublic(), "the code!"); err != nil {
		t.Fatal(err)
	}
	k, _ = lockoutAdmin(t, dir, tpm)
	if !k.administrator.State().Protected || k.lockout.held() {
		t.Fatal("not the state of the cut")
	}
	k.lockout.take(k.administrator.RecoveryPublic(), "the code!")
	if len(tpm.auth) != 32 || len(tpm.indexes) != 1 || !bytes.Equal(kept(t, k, "the code!"), tpm.auth) || tpm.wrong != 0 {
		t.Fatal("not set again after the cut")
	}
	// The removal refused by the TPM: the code stays, the lockout too.
	k.administrator.Unlock("the code!")
	before := bytes.Clone(tpm.auth)
	tpm.fail = errors.New("cut")
	if err := k.setCode("the code!", ""); !errors.Is(err, errLockoutFailed) || !bytes.Equal(tpm.auth, before) || !k.administrator.State().Protected || !bytes.Equal(kept(t, k, "the code!"), before) {
		t.Fatalf("removal refused: %v", err)
	}
	// The index of a code gone, left by a cut: removed at the start.
	if err := k.setCode("the code!", ""); err != nil || len(tpm.auth) != 0 {
		t.Fatalf("removal: %v", err)
	}
	tpm.indexes[lockoutIndexes[1]] = &fakeIndex{mark: lockoutMark([]byte("gone")), data: make([]byte, tpmseal.IndexSize)}
	k.tidyLockout()
	if len(tpm.indexes) != 0 {
		t.Fatal("the index of a code gone left")
	}
}

func TestLockoutTaken(t *testing.T) {
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, t.TempDir(), tpm)
	// No code: nothing taken.
	k.lockout.take(k.administrator.RecoveryPublic(), "the code!")
	if len(tpm.auth) != 0 || tpm.calls != 0 || len(tpm.indexes) != 0 {
		t.Fatal("taken without a code")
	}
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	// Set already: never taken again over it.
	before := bytes.Clone(tpm.auth)
	k.lockout.take(k.administrator.RecoveryPublic(), "the code!")
	if !bytes.Equal(tpm.auth, before) || tpm.wrong != 0 || !bytes.Equal(kept(t, k, "the code!"), before) {
		t.Fatal("taken over a lockout set")
	}
	// Nowhere but on our ISO.
	var none *tpmLockout
	none.take(k.administrator.RecoveryPublic(), "the code!")
	if none.held() || none.counting() {
		t.Fatal("held without a TPM")
	}
	// The index not made: the TPM left without.
	tpm2 := &fakeLockout{defineFail: errors.New("full")}
	k2, _ := lockoutAdmin(t, t.TempDir(), tpm2)
	if err := k2.setCode("", "the code!"); err != nil || len(tpm2.auth) != 0 {
		t.Fatalf("set without its index: %v", err)
	}
}

func TestLockoutReset(t *testing.T) {
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, t.TempDir(), tpm)
	if err := k.endWait(context.Background(), "a code", "", nil); !errors.Is(err, errLockoutNone) {
		t.Fatalf("nothing held: %v", err)
	}
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	tpm.waiting, tpm.failures = true, 10
	// A wrong code is refused by the administrator mechanism, before the
	// TPM, whose lockout it would block.
	if err := k.endWait(context.Background(), "not the code", "", nil); !errors.Is(err, admin.ErrWrong) || !tpm.waiting || tpm.wrong != 0 || tpm.indexWrong != 0 {
		t.Fatalf("wrong code: %v", err)
	}
	if err := k.endWait(context.Background(), "the code!", "", nil); err != nil || tpm.waiting || tpm.failures != 0 {
		t.Fatalf("right code: %v", err)
	}
	// The recovery key given to the code clears the count as well.
	tpm.failures = 3
	if _, err := k.private("the code!"); err != nil || tpm.failures != 0 {
		t.Fatalf("not cleared by a recovery: %v", err)
	}
	// A TPM that does not have the value kept: refused, said apart.
	tpm.auth, tpm.waiting = bytes.Repeat([]byte{7}, 32), true
	if err := k.endWait(context.Background(), "the code!", "", nil); !errors.Is(err, errLockoutNotReset) || !tpm.waiting {
		t.Fatalf("another value: %v", err)
	}
	// No index for this administrator: refused, said apart.
	tpm.indexes = nil
	if err := k.endWait(context.Background(), "the code!", "", nil); !errors.Is(err, errLockoutNotReset) || !tpm.waiting {
		t.Fatalf("no index: %v", err)
	}
}

// A change of the code cut at each step: the code of before or the new one
// always reads what the TPM holds, the next reading ends the change, and
// the code of before, even with the file of before, reads the new value
// nowhere.
func TestLockoutChangeCut(t *testing.T) {
	for _, cut := range []string{"index not made", "before the file", "before the TPM", "after the TPM", "refused", "index of before left"} {
		t.Run(cut, func(t *testing.T) {
			dir := t.TempDir()
			tpm := &fakeLockout{}
			k, _ := lockoutAdmin(t, dir, tpm)
			if err := k.setCode("", "first code"); err != nil {
				t.Fatal(err)
			}
			first := bytes.Clone(tpm.auth)
			beforePublic := k.administrator.RecoveryPublic()
			before, err := os.ReadFile(filepath.Join(dir, "admin.json"))
			if err != nil {
				t.Fatal(err)
			}
			switch cut {
			case "index not made":
				tpm.defineFail = errors.New("full")
				if err := k.setCode("first code", "second code"); !errors.Is(err, admin.ErrUnavailable) {
					t.Fatalf("changed without the index: %v", err)
				}
				if !bytes.Equal(tpm.auth, first) || !bytes.Equal(kept(t, k, "first code"), first) {
					t.Fatal("the code of before lost the value")
				}
				return
			case "before the file":
				// The new index made, the process stopped before the file.
				if _, err := k.lockout.prepare(beforePublic, []byte("a pair never written"), "first code", "second code"); err != nil {
					t.Fatal(err)
				}
				k, _ = lockoutAdmin(t, dir, tpm)
				k.tidyLockout()
				if len(tpm.indexes) != 1 || !bytes.Equal(kept(t, k, "first code"), first) || !bytes.Equal(tpm.auth, first) {
					t.Fatal("the code of before lost the value")
				}
				return
			case "before the TPM", "after the TPM":
				// The file written, the TPM not reached; or it took the new
				// value, the index not told.
				tpm.fail = errors.New("cut")
			case "refused":
				tpm.fail = tpmseal.ErrLockout
			case "index of before left":
				tpm.undefineFail = errors.New("cut")
			}
			if err := k.setCode("first code", "second code"); err != nil {
				t.Fatal(err)
			}
			var next []byte
			for _, i := range tpm.indexes {
				if bytes.Equal(i.mark, lockoutMark(k.administrator.RecoveryPublic())) {
					next = bytes.Clone(i.data[:lockoutSize])
				}
			}
			if cut == "index of before left" {
				if len(tpm.indexes) != 2 || !bytes.Equal(tpm.auth, next) {
					t.Fatal("not the state of the cut")
				}
				// Removed at the start.
				k, _ = lockoutAdmin(t, dir, tpm)
				k.tidyLockout()
				if len(tpm.indexes) != 1 {
					t.Fatal("the index of the code of before left")
				}
			} else {
				if !bytes.Equal(tpm.auth, first) || len(tpm.indexes) != 1 {
					t.Fatal("the one of before not held")
				}
				if cut == "after the TPM" {
					tpm.auth = bytes.Clone(next)
				}
				// Another change waits for the TPM.
				tpm.fail = tpmseal.ErrLockout
				k.administrator.Unlock("second code")
				if err := k.setCode("second code", "third code"); !errors.Is(err, errLockoutPending) {
					t.Fatalf("changed again: %v", err)
				}
				// Reopened, the next reading by the code ends the change.
				k, _ = lockoutAdmin(t, dir, tpm)
				wrong := tpm.wrong
				tpm.failures = 3
				if _, err := k.private("second code"); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(tpm.auth, next) || !bytes.Equal(kept(t, k, "second code"), next) || tpm.failures != 0 {
					t.Fatal("not ended")
				}
				// Asking the TPM to change from the value of before, which it
				// no longer holds, costs one wrong lockout value, once.
				if cut == "after the TPM" && tpm.wrong != wrong+1 || cut != "after the TPM" && tpm.wrong != wrong {
					t.Fatalf("%d wrong values", tpm.wrong-wrong)
				}
				if _, _, former, err := k.lockout.read(k.administrator.RecoveryPublic(), "second code"); err != nil || former != nil {
					t.Fatalf("the one of before still kept: %v", err)
				}
			}
			// The code of before, with the file of before, reads no value.
			old := t.TempDir()
			if err := os.WriteFile(filepath.Join(old, "admin.json"), before, 0o600); err != nil {
				t.Fatal(err)
			}
			o, _ := lockoutAdmin(t, old, tpm)
			if _, err := o.lockout.open(o.administrator.RecoveryPublic(), "first code"); !errors.Is(err, errLockoutNotKept) {
				t.Fatalf("read by the code of before: %v", err)
			}
			if tpm.indexWrong != 0 {
				t.Fatalf("%d wrong values of an index", tpm.indexWrong)
			}
		})
	}
}
