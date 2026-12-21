package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// fakeLockout is the lockout of a TPM: its authorization, the calls a
// wrong one would have cost, and those that went to it.
type fakeLockout struct {
	auth     []byte
	wrong    int
	calls    int
	waiting  bool
	failures uint32
	// fail makes the next change of the authorization fail, as a cut.
	fail error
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

// kept is the authorization the administrator keeps, opened by code.
func kept(t *testing.T, k *adminRecovery, code string) []byte {
	t.Helper()
	auth, err := k.administrator.LockoutAuth(code)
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
	// A random value, kept sealed, none of it drawn from the code.
	derived := sha256.Sum256([]byte("osixia-atoll lockout\x00first code"))
	plain := sha256.Sum256([]byte("first code"))
	if len(tpm.auth) != 32 || bytes.Equal(tpm.auth, derived[:]) || bytes.Equal(tpm.auth, plain[:]) || *changed != 1 {
		t.Fatalf("set: %x, %d changed", tpm.auth, *changed)
	}
	if !bytes.Equal(kept(t, k, "first code"), tpm.auth) {
		t.Fatal("not the one kept")
	}
	state, err := os.ReadFile(filepath.Join(dir, "admin.json"))
	if err != nil || bytes.Contains(state, tpm.auth) || !bytes.Contains(state, []byte(`"lockout"`)) {
		t.Fatalf("kept in clear or not kept: %v", err)
	}
	// Another computer, another value.
	other := &fakeLockout{}
	k2, _ := lockoutAdmin(t, t.TempDir(), other)
	if err := k2.setCode("", "first code"); err != nil || bytes.Equal(other.auth, tpm.auth) {
		t.Fatalf("the same value twice: %v", err)
	}
	// A change of the code draws another value, given to the TPM in place
	// of the one of before, which the file then forgets.
	first := bytes.Clone(tpm.auth)
	if err := k.setCode("first code", "second code"); err != nil {
		t.Fatal(err)
	}
	second := bytes.Clone(tpm.auth)
	if len(second) != 32 || bytes.Equal(second, first) || tpm.wrong != 0 || k.administrator.LockoutPending() || !bytes.Equal(kept(t, k, "second code"), second) {
		t.Fatal("the lockout not changed with the code")
	}
	if _, err := k.administrator.LockoutAuth("first code"); !errors.Is(err, admin.ErrWrong) {
		t.Fatalf("opened by the old code: %v", err)
	}
	// Reopened from the file: the new value.
	k, _ = lockoutAdmin(t, dir, tpm)
	if !bytes.Equal(kept(t, k, "second code"), second) {
		t.Fatal("not kept in the file")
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
	if len(tpm.auth) != 0 || tpm.wrong != 0 {
		t.Fatalf("removed: %x, %d wrong", tpm.auth, tpm.wrong)
	}
	if state, _ := os.ReadFile(filepath.Join(dir, "admin.json")); bytes.Contains(state, []byte(`"lockout"`)) {
		t.Fatal("kept after the code went")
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
	if auth, err := k.administrator.LockoutAuth("not the code"); !errors.Is(err, admin.ErrWrong) || auth != nil {
		t.Fatalf("opened by a wrong code: %v", err)
	}
	sealer.waiting = true
	if auth, err := k.administrator.LockoutAuth("the code!"); !errors.Is(err, admin.ErrTPMWait) || auth != nil {
		t.Fatalf("opened while the TPM waits: %v", err)
	}
	tpm.waiting = true
	if err := k.endWait("the code!"); !errors.Is(err, admin.ErrTPMWait) || !tpm.waiting || tpm.wrong != 0 {
		t.Fatalf("ended while the code could not be checked: %v", err)
	}
	// One more value let: the code checked, the count cleared.
	sealer.waiting = false
	if err := k.endWait("the code!"); err != nil || tpm.waiting || tpm.wrong != 0 {
		t.Fatalf("not ended: %v", err)
	}
}

// A cut between the file and the TPM leaves them agreeing, or gives the
// lockout a new value at the next check.
func TestLockoutAfterCut(t *testing.T) {
	dir := t.TempDir()
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, dir, tpm)
	// Set: the file written, the TPM not.
	tpm.fail = errors.New("cut")
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	if len(tpm.auth) != 0 {
		t.Fatal("set after the cut")
	}
	k, _ = lockoutAdmin(t, dir, tpm)
	k.lockout.take(k.administrator)
	if len(tpm.auth) != 32 || !bytes.Equal(kept(t, k, "the code!"), tpm.auth) {
		t.Fatal("not set again, or not the one kept")
	}
	// Removal: the TPM emptied, the file not (cut before it).
	k.administrator.Unlock("the code!")
	if err := k.lockout.remove(kept(t, k, "the code!")); err != nil {
		t.Fatal(err)
	}
	k, _ = lockoutAdmin(t, dir, tpm)
	if !k.administrator.State().Protected || k.lockout.held() {
		t.Fatal("not the state of the cut")
	}
	k.lockout.take(k.administrator)
	if len(tpm.auth) != 32 || !bytes.Equal(kept(t, k, "the code!"), tpm.auth) || tpm.wrong != 0 {
		t.Fatal("not set again after the cut")
	}
	// The removal refused by the TPM: the code stays, the lockout too.
	k.administrator.Unlock("the code!")
	before := bytes.Clone(tpm.auth)
	tpm.fail = errors.New("cut")
	if err := k.setCode("the code!", ""); !errors.Is(err, errLockoutFailed) || !bytes.Equal(tpm.auth, before) || !k.administrator.State().Protected {
		t.Fatalf("removal refused: %v", err)
	}
}

func TestLockoutTaken(t *testing.T) {
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, t.TempDir(), tpm)
	// No code: nothing taken.
	k.lockout.take(k.administrator)
	if len(tpm.auth) != 0 || tpm.calls != 0 {
		t.Fatal("taken without a code")
	}
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	// Set already: never taken again over it.
	before := bytes.Clone(tpm.auth)
	k.lockout.take(k.administrator)
	if !bytes.Equal(tpm.auth, before) || tpm.wrong != 0 {
		t.Fatal("taken over a lockout set")
	}
	// Nowhere but on our ISO.
	var none *tpmLockout
	none.take(k.administrator)
	if none.held() || none.counting() {
		t.Fatal("held without a TPM")
	}
}

func TestLockoutReset(t *testing.T) {
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, t.TempDir(), tpm)
	if err := k.endWait("a code"); !errors.Is(err, errLockoutNone) {
		t.Fatalf("nothing held: %v", err)
	}
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	tpm.waiting, tpm.failures = true, 10
	// A wrong code is refused by the administrator mechanism, before the
	// TPM, whose lockout it would block.
	if err := k.endWait("not the code"); !errors.Is(err, admin.ErrWrong) || !tpm.waiting || tpm.wrong != 0 {
		t.Fatalf("wrong code: %v", err)
	}
	if err := k.endWait("the code!"); err != nil || tpm.waiting || tpm.failures != 0 {
		t.Fatalf("right code: %v", err)
	}
	// The recovery key given to the code clears the count as well.
	tpm.failures = 3
	if _, err := k.private("the code!"); err != nil || tpm.failures != 0 {
		t.Fatalf("not cleared by a recovery: %v", err)
	}
	// A TPM that does not have the value kept: refused, said apart.
	tpm.auth, tpm.waiting = bytes.Repeat([]byte{7}, 32), true
	if err := k.endWait("the code!"); !errors.Is(err, errLockoutNotReset) || !tpm.waiting {
		t.Fatalf("another value: %v", err)
	}
}

// A change of the code cut at each step between the file and the TPM: the
// file keeps the value of before until the TPM took the new one, and the
// next check of the code ends the change; the code and the file of before
// open neither the new pair nor the new value.
func TestLockoutChangeCut(t *testing.T) {
	for _, cut := range []string{"before the TPM", "after the TPM", "refused"} {
		t.Run(cut, func(t *testing.T) {
			dir := t.TempDir()
			tpm := &fakeLockout{}
			k, _ := lockoutAdmin(t, dir, tpm)
			if err := k.setCode("", "first code"); err != nil {
				t.Fatal(err)
			}
			first := bytes.Clone(tpm.auth)
			before, err := os.ReadFile(filepath.Join(dir, "admin.json"))
			if err != nil {
				t.Fatal(err)
			}
			switch cut {
			case "before the TPM":
				// The file written, the TPM not reached.
				tpm.fail = errors.New("cut")
			case "after the TPM":
				// The TPM took it, the file not told: as a cut, the TPM
				// changed by hand after.
				tpm.fail = errors.New("cut")
			case "refused":
				tpm.fail = tpmseal.ErrLockout
			}
			if err := k.setCode("first code", "second code"); err != nil {
				t.Fatal(err)
			}
			if !k.administrator.LockoutPending() || !bytes.Equal(tpm.auth, first) {
				t.Fatal("the one of before not kept")
			}
			keys, err := k.administrator.RecoveryKeys("second code")
			if err != nil {
				t.Fatal(err)
			}
			_, next, err := k.administrator.PendingLockout(keys.Current())
			if err != nil {
				t.Fatal(err)
			}
			if cut == "after the TPM" {
				tpm.auth = bytes.Clone(next)
			}
			// Another change waits for the TPM.
			tpm.fail = tpmseal.ErrLockout
			if err := k.setCode("second code", "third code"); !errors.Is(err, errLockoutPending) {
				t.Fatalf("changed again: %v", err)
			}
			// Reopened, the next check of the code ends the change.
			k, _ = lockoutAdmin(t, dir, tpm)
			wrong := tpm.wrong
			if _, err := k.private("second code"); err != nil {
				t.Fatal(err)
			}
			if k.administrator.LockoutPending() || !bytes.Equal(tpm.auth, next) || !bytes.Equal(kept(t, k, "second code"), next) {
				t.Fatal("not ended")
			}
			// Asking the TPM to change from the value of before, which it
			// no longer holds, costs one wrong lockout value, once.
			if cut == "after the TPM" && tpm.wrong != wrong+1 || cut != "after the TPM" && tpm.wrong != wrong {
				t.Fatalf("%d wrong values", tpm.wrong-wrong)
			}
			// The code of before, with the file of before.
			old := t.TempDir()
			if err := os.WriteFile(filepath.Join(old, "admin.json"), before, 0o600); err != nil {
				t.Fatal(err)
			}
			o, _ := lockoutAdmin(t, old, &fakeLockout{})
			oldKeys, err := o.administrator.RecoveryKeys("first code")
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range oldKeys {
				if bytes.Equal(key.PublicKey().Bytes(), k.Public()) {
					t.Fatal("the new pair opened by the code of before")
				}
			}
			if got := kept(t, o, "first code"); bytes.Equal(got, next) || !bytes.Equal(got, first) {
				t.Fatal("the new value opened by the code of before")
			}
			if _, err := k.administrator.RecoveryKeys("first code"); !errors.Is(err, admin.ErrWrong) {
				t.Fatalf("the file of now opened by the code of before: %v", err)
			}
		})
	}
}
