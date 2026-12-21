package admin

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/tpmseal"
	"github.com/osixia/atoll/contracts/orgfile"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Without a code, the person is the administrator; with one, the mode opens
// by the code for the default duration, ends at Lock, and the code is kept across a
// restart, never in clear.
func TestCodeOpensTheMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s := a.State(); s.Protected || !s.Open || !a.Allowed() {
		t.Fatalf("without code: %+v", s)
	}
	if err := a.SetCode("court"); err != ErrShort {
		t.Fatalf("short code: %v", err)
	}
	if err := a.SetCode("une phrase assez longue"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "phrase") {
		t.Fatal("the code is written in clear")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	a.Lock()
	if a.Allowed() {
		t.Fatal("open after Lock")
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Allowed() || !again.State().Protected {
		t.Fatal("open after a restart")
	}
	if again.Unlock("une autre phrase") != ErrWrong || again.Allowed() {
		t.Fatal("opened by a wrong code")
	}
	if err := again.Unlock("une phrase assez longue"); err != nil || !again.Allowed() {
		t.Fatalf("not opened by the code: %v", err)
	}
	now := time.Now()
	again.now = func() time.Time { return now.Add(maxDuration + time.Second) }
	if again.Allowed() {
		t.Fatal("still open after its time")
	}
}

func TestDurationLimitsTheCurrentAuthorization(t *testing.T) {
	a, err := Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	now := start
	a.now = func() time.Time { return now }
	a.SetDurationMinutes(5)
	const code = "une phrase assez longue"
	if err := a.SetCode(code); err != nil {
		t.Fatal(err)
	}
	if !a.State().Until.Equal(start.Add(5 * time.Minute)) {
		t.Fatal("initial code ignored configured duration")
	}
	now = start.Add(2 * time.Minute)
	a.SetDurationMinutes(3)
	a.SetDurationMinutes(15)
	if !a.State().Until.Equal(start.Add(3 * time.Minute)) {
		t.Fatal("changing the limit restarted or extended the mode")
	}
	a.SetDurationMinutes(2)
	a.SetDurationMinutes(5)
	if a.Allowed() {
		t.Fatal("expired mode reopened")
	}
	if err := a.Unlock(code); err != nil {
		t.Fatal(err)
	}
	if !a.State().Until.Equal(now.Add(5 * time.Minute)) {
		t.Fatal("next authorization ignored configured duration")
	}
	a.Lock()
	a.SetDurationMinutes(1)
	if a.Allowed() {
		t.Fatal("locked mode reopened")
	}
}

// Too many codes refused make the next tries wait, even the right code,
// across a restart; once the wait is over, the right code opens.
func TestTooManyTriesWait(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, _ := Open(path)
	a.SetCode("une phrase assez longue")
	a.Lock()
	for range freeTries {
		a.Unlock("faux faux faux")
	}
	if err := a.Unlock("une phrase assez longue"); err != ErrWait {
		t.Fatalf("right code during the wait: %v", err)
	}
	again, _ := Open(path)
	if again.State().RetryAfter.IsZero() {
		t.Fatal("wait forgotten at a restart")
	}
	later := time.Now().Add(maxWait)
	again.now = func() time.Time { return later }
	if err := again.Unlock("une phrase assez longue"); err != nil || !again.Allowed() {
		t.Fatalf("after the wait: %v", err)
	}
}

// The code changes or goes only while the mode is open; without it, the
// person is the administrator again.
func TestSetCodeNeedsTheMode(t *testing.T) {
	a, _ := Open(filepath.Join(t.TempDir(), "admin.json"))
	a.SetCode("une phrase assez longue")
	a.Lock()
	if a.SetCode("") != ErrNeedsOn || a.SetCode("un autre code long") != ErrNeedsOn {
		t.Fatal("changed while closed")
	}
	a.Unlock("une phrase assez longue")
	if err := a.SetCode(""); err != nil {
		t.Fatal(err)
	}
	if s := a.State(); s.Protected || !s.Open {
		t.Fatalf("after removing the code: %+v", s)
	}
}

// A file from elsewhere is refused.
func TestOpenRefusesABadFile(t *testing.T) {
	for _, data := range []string{`{"version":99}`, `{"version":1,"print":"AAAA"}`, `{"version":1,"extra":1}`} {
		path := filepath.Join(t.TempDir(), "admin.json")
		os.WriteFile(path, []byte(data), 0o600)
		if _, err := Open(path); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
}

// The TPM controls authorization; the disk has no alternative code verifier.
// Faults and lockout remain distinct from a wrong code and never create a
// software copy. Each operation opens the protection afresh.
type testTPM struct {
	auth, secret []byte
	failure      error
	beforeChange func()
	reads        int
}

func (s *testTPM) Seal(data, auth []byte) ([]byte, []byte, error) {
	if s.failure != nil {
		return nil, nil, s.failure
	}
	s.auth = append([]byte{}, auth...)
	s.secret = append([]byte{}, data...)
	return []byte("public"), []byte("private"), nil
}
func (s *testTPM) Unseal(_, _, auth []byte) ([]byte, error) {
	s.reads++
	if s.beforeChange != nil {
		s.beforeChange()
	}
	if s.failure != nil {
		return nil, s.failure
	}
	if !bytes.Equal(auth, s.auth) {
		return nil, tpmseal.ErrAuth
	}
	return bytes.Clone(s.secret), nil
}
func TestTPMAuthorizationHasNoSoftwareFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	s := &testTPM{}
	a, err := Open(path, s)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.SetCode("code administrateur"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	for _, field := range []string{`"print"`, `"salt"`, `"time"`, `"memory"`, `"threads"`, `"sealed"`} {
		if bytes.Contains(data, []byte(field)) {
			t.Fatalf("offline verifier field %s", field)
		}
	}
	a.Lock()
	if err = a.Unlock("incorrect"); err != ErrWrong {
		t.Fatalf("wrong: %v", err)
	}
	s.failure = tpmseal.ErrLockout
	if err = a.Unlock("code administrateur"); err != ErrTPMWait {
		t.Fatalf("lockout: %v", err)
	}
	s.failure = errors.New("device lost")
	if err = a.Unlock("code administrateur"); err != ErrUnavailable || a.Allowed() {
		t.Fatalf("device failure: %v", err)
	}
	if err = a.ChangeCode("code administrateur", "autre code", false); err != ErrNeedsOn {
		t.Fatalf("changed closed: %v", err)
	}
	again, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = again.Unlock("code administrateur"); err != ErrUnavailable || again.Allowed() {
		t.Fatal("opened without the sealing TPM")
	}
	s.failure = nil
	a, err = Open(path, s)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Unlock("code administrateur"); err != nil {
		t.Fatal(err)
	}
	reads := s.reads
	a.Lock()
	if _, err = a.RecoveryPrivate("code administrateur"); err != nil || a.Allowed() || s.reads != reads+1 {
		t.Fatalf("recovery granted or cached administration: %v", err)
	}
}
func TestTPMFailureAtCreationKeepsNoCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, _ := Open(path, &testTPM{failure: errors.New("TPM broken")})
	if err := a.SetCode("un code assez long"); err != ErrUnavailable {
		t.Fatalf("creation: %v", err)
	}
	again, err := Open(path)
	if err != nil || again.State().Protected {
		t.Fatal("failed creation committed a fallback")
	}
}
func TestProtectionStateCannotDisappear(t *testing.T) {
	for _, bad := range []string{"missing", `{"version":2,"key":{}}`, `{"version":2} {}`, `{"version":1,"print":"AAAA"}`} {
		t.Run(bad, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "admin.json")
			a, _ := Open(path)
			if err := a.SetCode("un code assez long"); err != nil {
				t.Fatal(err)
			}
			if bad == "missing" {
				os.Remove(path)
			} else {
				os.WriteFile(path, []byte(bad), 0o600)
			}
			a, err := Open(path)
			if err == nil || a == nil || !a.State().Protected || a.Allowed() || a.Unlock("un code assez long") != ErrUnavailable {
				t.Fatalf("invalid state opened: %v", err)
			}
		})
	}
}
func TestInterruptedCodeChangeKeepsRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, _ := Open(path)
	if err := a.SetCode("le code précédent"); err != nil {
		t.Fatal(err)
	}
	token, err := recoverykey.Seal(a.RecoveryPublic(), []byte("recovery"))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err = a.ChangeCode("faux", "le nouveau code", false); err != ErrWrong {
		t.Fatalf("wrong change: %v", err)
	}
	if err = a.ChangeCode("le code précédent", "le nouveau code", false); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name, code string
		old        bool
	}{{"before commit", "le code précédent", true}, {"after commit", "le nouveau code", false}} {
		t.Run(scenario.name, func(t *testing.T) {
			image, _ := os.ReadFile(path)
			if scenario.old {
				image = before
			}
			other := filepath.Join(t.TempDir(), "admin.json")
			os.WriteFile(other, image, 0o600)
			resumed, err := Open(other)
			if err != nil {
				t.Fatal(err)
			}
			keys, err := resumed.RecoveryKeys(scenario.code)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := keys.Open(token); err != nil || string(got) != "recovery" {
				t.Fatalf("recovery lost after cut: %v", err)
			}
		})
	}
}
func TestRefusedTryIsDurableBeforeTPM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	s := &testTPM{}
	a, _ := Open(path, s)
	if err := a.SetCode("le code précédent"); err != nil {
		t.Fatal(err)
	}
	s.beforeChange = func() {
		disk, err := Open(path, s)
		if err != nil {
			t.Fatal(err)
		}
		if disk.f.Refused != 1 {
			t.Fatal("try not committed before authorization")
		}
	}
	if err := a.ChangeCode("le code précédent", "le nouveau code", false); err != nil {
		t.Fatal(err)
	}
}
func TestUnreadableStorageClosesAuthorization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, _ := Open(path)
	if err := a.SetCode("un code assez long"); err != nil {
		t.Fatal(err)
	}
	// A directory in place of the file prevents commit, even as root.
	os.Remove(path)
	os.Mkdir(path, 0o700)
	if err := a.Unlock("un code assez long"); err != ErrUnavailable || a.Allowed() {
		t.Fatalf("opened without durable state: %v", err)
	}
}

// A local interactive operation, including the durable attempt and success
// writes. The TPM path is measured separately on qualified real hardware.
func BenchmarkVerifyCodeWithoutTPM(b *testing.B) {
	a, err := Open(filepath.Join(b.TempDir(), "admin.json"))
	if err != nil {
		b.Fatal(err)
	}
	if err = a.SetCode("un code assez long"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err = a.Check("un code assez long"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestStateMustBeARegularFile(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "directory"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "admin.json")
			a, _ := Open(path)
			if err := a.SetCode("un code assez long"); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(path)
			os.Remove(path)
			switch kind {
			case "symlink":
				os.WriteFile(path+".copy", data, 0o600)
				if err := os.Symlink(path+".copy", path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				os.Mkdir(path, 0o700)
			}
			a, err := Open(path)
			if err == nil || a.Allowed() {
				t.Fatalf("accepted %s", kind)
			}
		})
	}
}

// The initial code of an organization file protects the computer by its
// print alone: a wrong code is counted, the right one opens the mode and is
// then protected as any, the print forgotten; a code set stays.
func TestInitialCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	code := "le code initial de l’organisation"
	print, err := orgfile.AdministratorCodePrint(code)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetInitial(print[:10]); err == nil {
		t.Fatal("invalid print kept")
	}
	if err := a.SetInitial(print); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s := again.State(); !s.Protected || s.Open {
		t.Fatalf("not protected by the initial print: %+v", s)
	}
	if again.Unlock("pas le code initial du tout") != ErrWrong || again.f.Refused != 1 || again.Allowed() {
		t.Fatal("wrong initial code not refused and counted")
	}
	if err := again.Unlock(code); err != nil || !again.Allowed() {
		t.Fatal(err)
	}
	if again.f.Key == nil || again.f.Initial != nil || again.f.Refused != 0 {
		t.Fatalf("not protected as any code: %+v", again.f)
	}
	if b, _ := os.ReadFile(path); bytes.Contains(b, []byte(`"initial"`)) {
		t.Fatal("print kept")
	}
	other, _ := orgfile.AdministratorCodePrint("un autre code initial assez long")
	if err := again.SetInitial(other); err != nil || again.f.Initial != nil {
		t.Fatal("a code set replaced by a print", err)
	}
	again.Lock()
	if err := again.Check(code); err != nil {
		t.Fatal(err)
	}
	// Forgotten before use: unprotected again.
	b, _ := Open(filepath.Join(t.TempDir(), "admin.json"))
	if err := b.SetInitial(print); err != nil || !b.State().Protected {
		t.Fatal(err)
	}
	if err := b.SetInitial(nil); err != nil || b.State().Protected {
		t.Fatal(err)
	}
}

// The authorization of the lockout of the TPM: sealed for the recovery key,
// opened only by the code, drawn again at a change of the code, the one of
// before kept with it until the TPM took the new one, gone with the code;
// a file that bears one without the key, or of another size, is refused.
func TestLockoutAuthorization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.NewLockout(); !errors.Is(err, ErrNoRecovery) {
		t.Fatalf("drawn without a code: %v", err)
	}
	if err := a.SetCode("une phrase assez longue"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.LockoutAuth("une phrase assez longue"); !errors.Is(err, ErrNoLockout) {
		t.Fatalf("none kept: %v", err)
	}
	auth, err := a.NewLockout()
	if err != nil || len(auth) != recoverykey.LockoutSize {
		t.Fatalf("drawn: %v", err)
	}
	if b, _ := os.ReadFile(path); bytes.Contains(b, auth) {
		t.Fatal("kept in clear")
	}
	if got, err := a.LockoutAuth("pas la bonne phrase"); !errors.Is(err, ErrWrong) || got != nil {
		t.Fatalf("opened by a wrong code: %v", err)
	}
	before, _ := os.ReadFile(path)
	change, err := a.Change("une phrase assez longue", "une autre phrase longue", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(change.Former, auth) || len(change.Auth) != recoverykey.LockoutSize || bytes.Equal(change.Auth, auth) {
		t.Fatal("not a new authorization in place of the one kept")
	}
	if data, _ := os.ReadFile(path); bytes.Contains(data, change.Auth) || bytes.Contains(data, auth) {
		t.Fatal("kept in clear")
	}
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Until the TPM takes it, the one of before is kept, for the new pair.
	if !b.LockoutPending() {
		t.Fatal("the one of before not kept")
	}
	if _, err := b.Change("une autre phrase longue", "une troisième phrase", true, nil); !errors.Is(err, ErrNeedsOn) {
		t.Fatalf("closed: %v", err)
	}
	if err := b.Unlock("une autre phrase longue"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Change("une autre phrase longue", "une troisième phrase", true, nil); !errors.Is(err, ErrLockoutPending) {
		t.Fatalf("changed again before the TPM took it: %v", err)
	}
	keys, err := b.RecoveryKeys("une autre phrase longue")
	if err != nil {
		t.Fatal(err)
	}
	former, now, err := b.PendingLockout(keys.Current())
	if err != nil || !bytes.Equal(former, auth) || !bytes.Equal(now, change.Auth) {
		t.Fatalf("pending: %v", err)
	}
	if err := b.LockoutSettled(); err != nil || b.LockoutPending() {
		t.Fatalf("settled: %v", err)
	}
	if got, err := b.LockoutAuth("une autre phrase longue"); err != nil || !bytes.Equal(got, change.Auth) {
		t.Fatalf("not the new one: %v", err)
	}
	// The code of before, with the file of before, opens neither the new
	// pair nor the new authorization.
	old := filepath.Join(t.TempDir(), "admin.json")
	os.WriteFile(old, before, 0o600)
	o, err := Open(old)
	if err != nil {
		t.Fatal(err)
	}
	oldKeys, err := o.RecoveryKeys("une phrase assez longue")
	if err != nil {
		t.Fatal(err)
	}
	newKeys, _ := b.RecoveryKeys("une autre phrase longue")
	for _, k := range oldKeys {
		if bytes.Equal(k.PublicKey().Bytes(), newKeys.Current().PublicKey().Bytes()) {
			t.Fatal("the new pair opened by the code of before")
		}
	}
	if got, err := o.LockoutAuth("une phrase assez longue"); err != nil || bytes.Equal(got, change.Auth) {
		t.Fatalf("the new authorization opened by the code of before: %v", err)
	}
	if _, err := b.RecoveryKeys("une phrase assez longue"); !errors.Is(err, ErrWrong) {
		t.Fatalf("the new file opened by the code of before: %v", err)
	}
	if err := b.Unlock("une autre phrase longue"); err != nil {
		t.Fatal(err)
	}
	if err := b.ChangeCode("une autre phrase longue", "", false); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); bytes.Contains(data, []byte(`"lockout"`)) {
		t.Fatal("kept after the code")
	}
	for _, f := range []string{
		`{"version":2,"lockout":"AAAA"}`,
	} {
		if err := os.WriteFile(path, []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil {
			t.Fatalf("accepted %s", f)
		}
	}
}

// A change of the code draws a new pair; the key of before stays, under
// the new code alone, while something is sealed for it, and goes once
// nothing is; too many kept refuse the change, before the code is tried.
func TestFormerRecoveryKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, _ := Open(path)
	if err := a.SetCode("le premier code"); err != nil {
		t.Fatal(err)
	}
	first := a.RecoveryPublic()
	token, _ := recoverykey.Seal(first, []byte("first vault"))
	used := map[string]bool{recoverykey.Print(first): true}
	keep := func(p string) bool { return used[p] }
	if _, err := a.Change("le premier code", "le deuxième code", true, keep); err != nil {
		t.Fatal(err)
	}
	second := a.RecoveryPublic()
	if bytes.Equal(first, second) {
		t.Fatal("the same pair")
	}
	if prints := a.FormerPrints(); len(prints) != 1 || prints[0] != recoverykey.Print(first) {
		t.Fatalf("former %v", prints)
	}
	keys, err := a.RecoveryKeys("le deuxième code")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := keys.Open(token); err != nil || string(got) != "first vault" {
		t.Fatalf("a vault not opened since lost: %v", err)
	}
	// The second key designated by nothing: not kept at the next change.
	if _, err := a.Change("le deuxième code", "le troisième code", true, keep); err != nil {
		t.Fatal(err)
	}
	if prints := a.FormerPrints(); len(prints) != 1 || prints[0] != recoverykey.Print(first) {
		t.Fatalf("former %v", prints)
	}
	// The vault took the new lock: the key of before goes.
	delete(used, recoverykey.Print(first))
	if err := a.Forget(keep); err != nil || len(a.FormerPrints()) != 0 {
		t.Fatalf("not forgotten: %v", err)
	}
	keys, _ = a.RecoveryKeys("le troisième code")
	if _, err := keys.Open(token); err == nil || len(keys) != 1 {
		t.Fatal("still opened")
	}
	// Too many kept: refused, the try not counted.
	all := func(string) bool { return true }
	for i := range recoverykey.MaxFormer {
		code := fmt.Sprintf("le code numéro %d", i)
		prev := "le troisième code"
		if i > 0 {
			prev = fmt.Sprintf("le code numéro %d", i-1)
		}
		if _, err := a.Change(prev, code, true, all); err != nil {
			t.Fatalf("change %d: %v", i, err)
		}
	}
	last := fmt.Sprintf("le code numéro %d", recoverykey.MaxFormer-1)
	if _, err := a.Change(last, "un code de plus", true, all); !errors.Is(err, ErrTooManyFormer) || a.f.Refused != 0 {
		t.Fatalf("too many: %v", err)
	}
	reopened, err := Open(path)
	if err != nil || len(reopened.FormerPrints()) != recoverykey.MaxFormer {
		t.Fatalf("reopened: %v", err)
	}
}
