package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func testAdmissions(t *testing.T) (*admissions, *bool, string) {
	path := filepath.Join(t.TempDir(), "admissions.json")
	protected := true
	a, err := openAdmissions(path, func() string { return "p1" }, func() bool { return protected }, func(code string) error {
		if code == "code administrateur" {
			return nil
		}
		return errors.New("wrong")
	})
	if err != nil {
		t.Fatal(err)
	}
	a.newCode = func() (string, error) { return strings.Repeat("7", recoveryLength), nil }
	return a, &protected, path
}

// On a computer with a code of the administrator, a person starts only with
// it, or with their activation code, once; the state is kept.
func TestAdmissions(t *testing.T) {
	a, protected, path := testAdmissions(t)
	if !a.Required() {
		t.Fatal("not required with a code of the administrator")
	}
	if err := a.Admit(""); !errors.Is(err, errAdmissionCode) {
		t.Fatalf("no code: %v", err)
	}
	if err := a.Admit("mauvais"); !errors.Is(err, errAdmissionWrong) {
		t.Fatalf("wrong administrator code: %v", err)
	}
	code, err := a.NewCodeFor("p1")
	if err != nil {
		t.Fatal(err)
	}
	if !a.State().CodePending {
		t.Fatal("code not pending")
	}
	if err := a.Admit(strings.Repeat("6", recoveryLength)); !errors.Is(err, errAdmissionWrong) {
		t.Fatalf("wrong activation code: %v", err)
	}
	// Typed with spaces and small letters, as the recovery code.
	if err := a.Admit(strings.ToLower(code[:4]) + " " + code[4:]); err != nil {
		t.Fatal(err)
	}
	if a.Required() || a.State().CodePending {
		t.Fatalf("after: %v", a.State())
	}
	if _, err := a.NewCodeFor("p1"); err == nil {
		t.Fatal("code drawn for a person admitted")
	}
	again, err := openAdmissions(path, func() string { return "p1" }, func() bool { return *protected }, nil)
	if err != nil || again.Required() {
		t.Fatalf("not kept: %v", err)
	}
	// Another person, on the same file, is not.
	other, err := openAdmissions(path, func() string { return "p2" }, func() bool { return true }, nil)
	if err != nil || !other.Required() {
		t.Fatalf("other person: %v", err)
	}
}

func TestAdmissionsAdministratorCode(t *testing.T) {
	a, _, _ := testAdmissions(t)
	if err := a.Admit("code administrateur"); err != nil || a.Required() {
		t.Fatalf("administrator code: %v", err)
	}
}

// Without code of the administrator, nothing is asked.
func TestAdmissionsFree(t *testing.T) {
	a, protected, _ := testAdmissions(t)
	*protected = false
	if a.Required() {
		t.Fatal("required without code")
	}
	if err := a.Admit(""); err != nil {
		t.Fatal(err)
	}
	*protected = true
	if a.Required() {
		t.Fatal("locked out once a code is set")
	}
}

// clocks gives a the clock of the computer and the time since
// osixia-atoll-agent started, both moved by the test.
func clocks(a *admissions) (wall *time.Time, elapsed *time.Duration) {
	wall, elapsed = new(time.Time), new(time.Duration)
	*wall = time.Unix(1_800_000_000, 0)
	a.now = func() time.Time { return *wall }
	a.elapsed = func() time.Duration { return *elapsed }
	return wall, elapsed
}

// wrongCodes types n wrong activation codes, each refused.
func wrongCodes(t *testing.T, a *admissions, n int) {
	t.Helper()
	for range n {
		if err := a.Admit(strings.Repeat("6", recoveryLength)); !errors.Is(err, errAdmissionWrong) {
			t.Fatal(err)
		}
	}
}

// Too many wrong activation codes wait, as the secrets, a wait that
// doubles up to vaultMaxWait; the state tells when it ends.
func TestAdmissionsWait(t *testing.T) {
	a, _, _ := testAdmissions(t)
	wall, elapsed := clocks(a)
	if _, err := a.NewCodeFor("p1"); err != nil {
		t.Fatal(err)
	}
	wrongCodes(t, a, vaultFreeTries)
	right := strings.Repeat("7", recoveryLength)
	if err := a.Admit(right); !errors.Is(err, errVaultWait) {
		t.Fatalf("no wait: %v", err)
	}
	if got := a.State().RetryAfter; got != wall.Add(vaultFirstWait).Unix() {
		t.Fatalf("retry after %d", got)
	}
	for i, want := range []time.Duration{vaultFirstWait, 2 * vaultFirstWait, 4 * vaultFirstWait} {
		*elapsed += want - time.Second
		if err := a.Admit(right); !errors.Is(err, errVaultWait) {
			t.Fatalf("%d: no wait: %v", i, err)
		}
		*elapsed += time.Second
		if left := a.waitLeft("p1"); left != 0 {
			t.Fatalf("%d: %v left", i, left)
		}
		wrongCodes(t, a, 1)
		if left := a.waitLeft("p1"); left != 2*want {
			t.Fatalf("%d: wait %v, not %v", i, left, 2*want)
		}
	}
	// Bounded, however many.
	for range 20 {
		*elapsed += vaultMaxWait
		wrongCodes(t, a, 1)
	}
	if left := a.waitLeft("p1"); left != vaultMaxWait {
		t.Fatalf("wait %v past the bound", left)
	}
	// The right code, once waited, lets in and forgets the wrong ones.
	*elapsed += vaultMaxWait
	if err := a.Admit(right); err != nil {
		t.Fatal(err)
	}
	if a.tries.Refused("p1") != 0 || a.waitLeft("p1") != 0 || a.State().RetryAfter != 0 {
		t.Fatal("wrong codes kept after the right one")
	}
}

// The clock of the computer moved forward shortens no wait, and the
// interface is told its end on the clock as it reads then.
func TestAdmissionsWaitClockMoved(t *testing.T) {
	a, _, _ := testAdmissions(t)
	wall, elapsed := clocks(a)
	if _, err := a.NewCodeFor("p1"); err != nil {
		t.Fatal(err)
	}
	wrongCodes(t, a, vaultFreeTries)
	*wall = wall.Add(48 * time.Hour)
	*elapsed += time.Second
	if err := a.Admit(strings.Repeat("7", recoveryLength)); !errors.Is(err, errVaultWait) {
		t.Fatalf("clock moved: %v", err)
	}
	if got, want := a.State().RetryAfter, wall.Add(vaultFirstWait-time.Second).Unix(); got != want {
		t.Fatalf("retry after %d, not %d", got, want)
	}
}

// A restart of osixia-atoll-agent starts the wait kept again whole, for
// each person; a copy of the file put back while it runs takes nothing
// away.
func TestAdmissionsWaitRestart(t *testing.T) {
	a, _, path := testAdmissions(t)
	_, elapsed := clocks(a)
	if _, err := a.NewCodeFor("p1"); err != nil {
		t.Fatal(err)
	}
	triesPath := filepath.Join(filepath.Dir(path), activationTriesFile)
	wrongCodes(t, a, vaultFreeTries)
	older, err := os.ReadFile(triesPath)
	if err != nil {
		t.Fatal(err)
	}
	*elapsed += vaultFirstWait
	wrongCodes(t, a, 1)
	// An older copy put back while it runs.
	if err := os.WriteFile(triesPath, older, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Admit(strings.Repeat("7", recoveryLength)); !errors.Is(err, errVaultWait) {
		t.Fatalf("copy put back: %v", err)
	}
	*elapsed += 2 * vaultFirstWait
	wrongCodes(t, a, 1)
	kept, err := os.ReadFile(triesPath)
	if err != nil {
		t.Fatal(err)
	}

	again, err := openAdmissions(path, func() string { return "p1" }, func() bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, elapsed = clocks(again)
	*elapsed = time.Millisecond
	if refused := again.tries.Refused("p1"); refused != vaultFreeTries+2 {
		t.Fatalf("kept %d: %s", refused, kept)
	}
	if left := again.waitLeft("p1"); left != 4*vaultFirstWait {
		t.Fatalf("restarted with %v left", left)
	}
	*elapsed += 4*vaultFirstWait - time.Second
	if err := again.Admit(strings.Repeat("7", recoveryLength)); !errors.Is(err, errVaultWait) {
		t.Fatalf("restart shortened the wait: %v", err)
	}
	// Another person waits nothing for her.
	other, err := openAdmissions(path, func() string { return "p2" }, func() bool { return true }, nil)
	if err != nil || other.waitLeft("p2") != 0 {
		t.Fatalf("other person: %v", err)
	}
}

// A file of wrong codes that cannot be read makes every person wait,
// rather than start from none.
func TestAdmissionsTriesUnread(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admissions.json")
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), activationTriesFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := openAdmissions(path, func() string { return "p1" }, func() bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.waitLeft("p1") <= 0 {
		t.Fatal("no wait with the file unread")
	}
}

// The API: the new code reserved, the state in every response, the codes
// never passed on; changed told once let in.
func TestWithAdmissions(t *testing.T) {
	a, _, _ := testAdmissions(t)
	open, changes := false, 0
	var seen []*agentv1.Request
	call := withVaultLock(withAdmissions(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		seen = append(seen, r)
		return &agentv1.Response{}
	}, a, func() bool { return open }, func() { changes++ }), a.Required, a.Required)
	ctx := context.Background()
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_NEW_ACTIVATION_CODE}); r.Error != errReserved.Error() || r.ActivationCode != "" {
		t.Fatalf("code drawn outside the administrator mode: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CREATE_VAULT}); r.Error != errAdmissionCode.Error() {
		t.Fatalf("vault made before admission: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET}); r.Error != errAdmissionCode.Error() {
		t.Fatalf("islet added before admission: %v", r)
	}
	open = true
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_NEW_ACTIVATION_CODE}); r.Error != errPersonUnknown.Error() || r.ActivationCode != "" {
		t.Fatalf("code drawn for no one: %v", r)
	}
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_NEW_ACTIVATION_CODE, PersonId: "p1"})
	if len(r.ActivationCode) != recoveryLength || !r.Admission.CodePending {
		t.Fatalf("new code: %v", r)
	}
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIT, AdmissionCode: r.ActivationCode})
	if r.Error != "" || !r.Admission.Admitted || changes != 1 {
		t.Fatalf("admit: %v, %d changes", r, changes)
	}
	for _, request := range seen {
		if request.AdmissionCode != "" {
			t.Fatalf("code passed on: %v", request)
		}
	}
}

// The activation codes set for a person: an identifier and a print checked,
// the person no longer let in until it is typed, a fresh code never for a
// person let in.
func TestSetActivation(t *testing.T) {
	a, _, _ := testAdmissions(t)
	if _, err := a.NewCodeFor("P/1"); !errors.Is(err, errPersonUnknown) {
		t.Fatalf("code for an invalid person: %v", err)
	}
	if err := a.SetActivationPrint("p1", []byte("short")); !errors.Is(err, errPersonUnknown) {
		t.Fatalf("invalid print: %v", err)
	}
	if err := a.SetActivation("p1", "not a code"); !errors.Is(err, errAdmissionWrong) {
		t.Fatalf("invalid code: %v", err)
	}
	if err := a.Grant("p1"); err != nil || a.Required() {
		t.Fatalf("grant: %v", err)
	}
	if _, err := a.NewCodeFor("p1"); err == nil || a.Required() {
		t.Fatalf("fresh code for a person let in: %v", err)
	}
	code := strings.Repeat("5", recoveryLength)
	if err := a.SetActivation("p1", strings.ToLower(code[:4])+"-"+code[4:]); err != nil || !a.Required() || !a.State().CodePending {
		t.Fatalf("activation set: %v, %v", err, a.State())
	}
	if err := a.Admit(code); err != nil || a.Required() {
		t.Fatalf("admit with the code set: %v", err)
	}
}

// An activation code whose use could not be kept is not used up: it is
// still asked, on a computer without a code of the administrator too, and
// lets in once the disk takes it.
func TestAdmitNotKept(t *testing.T) {
	a, protected, path := testAdmissions(t)
	*protected = false
	code, err := a.NewCodeFor("p1")
	if err != nil {
		t.Fatal(err)
	}
	// Under a file, nothing is written, root included.
	a.path = filepath.Join(path, "admissions.json")
	for _, try := range []string{code, code} {
		if err := a.Admit(try); err == nil || errors.Is(err, errAdmissionWrong) {
			t.Fatalf("not kept: %v", err)
		}
		if !a.Required() || a.State().Admitted || !a.State().CodePending {
			t.Fatalf("after a use not kept: %v", a.State())
		}
	}
	if err := a.Admit(""); !errors.Is(err, errAdmissionCode) {
		t.Fatalf("without a code: %v", err)
	}
	if refused := a.tries.Refused("p1"); refused != 0 {
		t.Fatalf("%d wrong codes counted", refused)
	}
	a.path = path
	if err := a.Admit(code); err != nil || a.Required() {
		t.Fatalf("once kept: %v", err)
	}
}

// Nothing is written for a person of whom nothing is kept, a disk that
// refuses included: the file always opens again.
func TestForgetSomeoneAbsent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "admissions.json")
	open := func() *admissions {
		a, err := openAdmissions(path, func() string { return "p1" }, func() bool { return true }, func(string) error { return errAdmissionWrong })
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := open()
	code, err := a.NewCodeFor("p1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	absent, present := a.Forget("p2"), a.Forget("p1")
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if absent != nil || present == nil {
		t.Fatalf("absent %v, present %v", absent, present)
	}
	if err := a.Admit(code); err != nil {
		t.Fatalf("her code lost by the failure: %v", err)
	}
	if !open().isAdmitted("p1") {
		t.Fatal("not kept")
	}
}
