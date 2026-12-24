package main

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/statecopy"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/policy"
)

const (
	beforeBase  = "osixia-atoll-1-a"
	runningBase = "osixia-atoll-2-b"
)

func bootFiles(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func wantFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// firmwareStart is what systemd-boot does with these names, as its source
// has it (boot.c, v259): the entries without tries left last, then the
// newest; one counted loses a try, and one without any gets a failure more.
func firmwareStart(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	best, bestKey := "", ""
	for _, e := range entries {
		name := e.Name()
		base, count, counted := strings.Cut(strings.TrimSuffix(name, ".efi"), "+")
		if !strings.HasSuffix(name, ".efi") {
			continue
		}
		key := "1" + base
		if counted && strings.HasPrefix(count, "0") {
			key = "0" + base
		}
		if key > bestKey {
			best, bestKey = name, key
		}
	}
	base, count, counted := strings.Cut(strings.TrimSuffix(best, ".efi"), "+")
	if counted {
		next := map[string]string{"1": "+0-1", "0": "+0-1", "0-1": "+0-2"}[count]
		if err := os.Rename(filepath.Join(dir, best), filepath.Join(dir, base+next+".efi")); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

// confirm is systemd-bless-boot once the start succeeded.
func confirm(t *testing.T, dir, base string) {
	t.Helper()
	for _, c := range []string{"+0-1", "+0-2"} {
		_ = os.Rename(filepath.Join(dir, base+c+".efi"), filepath.Join(dir, base+".efi"))
	}
}

// The version before is tried once, though the running one is newer; its
// start failed, the running one comes back by itself and is confirmed.
func TestReturnTriedOnce(t *testing.T) {
	dir := bootFiles(t, beforeBase+".efi", runningBase+".efi")
	if err := publishReturn(dir, beforeBase+".efi", beforeBase, runningBase); err != nil {
		t.Fatal(err)
	}
	wantFiles(t, dir, beforeBase+"+1.efi", runningBase+"+0.efi")
	if got := firmwareStart(t, dir); got != beforeBase {
		t.Fatal("not tried:", got)
	}
	if got := firmwareStart(t, dir); got != runningBase {
		t.Fatal("tried twice:", got)
	}
	confirm(t, dir, runningBase)
	wantFiles(t, dir, beforeBase+"+0-1.efi", runningBase+".efi")

	dir = bootFiles(t, beforeBase+".efi", runningBase+".efi")
	if err := publishReturn(dir, beforeBase+".efi", beforeBase, runningBase); err != nil {
		t.Fatal(err)
	}
	confirm(t, dir, firmwareStart(t, dir))
	for range 2 {
		if got := firmwareStart(t, dir); got != beforeBase {
			t.Fatal("the version left started again:", got)
		}
	}
	// The next update takes the place of the version left.
	p := slotPlan{Active: "a", Current: systemDeployment{Version: "1"}, Other: &systemDeployment{Version: "2"}, Linked: true}
	if got, err := p.bootEntries(dir, "good"); err != nil || got != runningBase+"+0.efi" {
		t.Fatal(got, err)
	}
}

// Cut anywhere, a return leaves a version already confirmed to start, and
// withdrawing it, from any step, puts both names back.
func TestReturnCuts(t *testing.T) {
	for name, files := range map[string][]string{
		"before":                 {beforeBase + ".efi", runningBase + ".efi"},
		"between":                {beforeBase + "+1.efi", runningBase + ".efi"},
		"published":              {beforeBase + "+1.efi", runningBase + "+0.efi"},
		"withdrawal interrupted": {beforeBase + "+1.efi", runningBase + ".efi"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := bootFiles(t, files...)
			for range 2 {
				if err := withdrawReturn(dir, beforeBase, runningBase, true); err != nil {
					t.Fatal(err)
				}
				wantFiles(t, dir, beforeBase+".efi", runningBase+".efi")
			}
			if name != "published" {
				if got := firmwareStart(t, bootFiles(t, files...)); got != runningBase {
					t.Fatal("started", got)
				}
			}
		})
	}
	// Asked again after a cut in between, it goes on from there.
	dir := bootFiles(t, beforeBase+"+1.efi", runningBase+".efi")
	if err := publishReturn(dir, beforeBase+"+1.efi", beforeBase, runningBase); err != nil {
		t.Fatal(err)
	}
	wantFiles(t, dir, beforeBase+"+1.efi", runningBase+"+0.efi")
	// In another start, the image set aside is not confirmed by hand.
	if withdrawReturn(dir, beforeBase, runningBase, false) == nil {
		t.Fatal("an unconfirmed image given its name back")
	}
	wantFiles(t, dir, beforeBase+"+1.efi", runningBase+"+0.efi")
	// Neither name replaces another file.
	dir = bootFiles(t, beforeBase+".efi", beforeBase+"+1.efi", runningBase+".efi")
	if publishReturn(dir, beforeBase+".efi", beforeBase, runningBase) == nil {
		t.Fatal("replaced an unexpected file")
	}
}

func TestRevokedImage(t *testing.T) {
	digest := make([]byte, 32)
	digest[0] = 7
	other := make([]byte, 32)
	_, list := dbxPayloadOf(digest)
	_, without := dbxPayloadOf(other)
	certificates := slices.Clone(list)
	certificates[0] ^= 0xff
	for _, c := range []struct {
		name          string
		dbx           []byte
		revoked, fail bool
	}{
		{"none", nil, false, false},
		{"named", list, true, false},
		{"another", without, false, false},
		{"second list", slices.Concat(without, list), true, false},
		{"after a list of another type", slices.Concat(certificates, list), true, false},
		{"another type alone", certificates, false, false},
		{"cut", list[:len(list)-1], false, true},
		{"short", list[:20], false, true},
	} {
		got, err := revokedImage(c.dbx, digest)
		if got != c.revoked || (err != nil) != c.fail {
			t.Errorf("%s: %v, %v", c.name, got, err)
		}
	}
	looped := slices.Clone(list)
	binary.LittleEndian.PutUint32(looped[16:], 0)
	if _, err := revokedImage(looped, digest); err == nil {
		t.Error("empty list accepted")
	}
}

// Both the dbx of the firmware and the one of this version, not written
// yet, refuse the image they name.
func TestReturnNotRevoked(t *testing.T) {
	u, _, _, _ := dbxFixture(t)
	path := filepath.Join(u.boot, "osixia-atoll-2026.11.0-b.efi")
	_, unrelated := dbxPayload("another image")
	writeVar(u.seal, "dbx", efiImageDB, unrelated)
	if err := checkNotRevoked(u.seal, path); err != nil {
		t.Fatal(err)
	}
	payload, list := dbxPayloadOf(authenticode(t, path))
	if err := os.WriteFile(filepath.Join(u.seal.enroll, dbxFile), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if checkNotRevoked(u.seal, path) == nil {
		t.Fatal("revoked by this version, accepted")
	}
	if err := os.Remove(filepath.Join(u.seal.enroll, dbxFile)); err != nil {
		t.Fatal(err)
	}
	if err := checkNotRevoked(u.seal, path); err != nil {
		t.Fatal(err)
	}
	writeVar(u.seal, "dbx", efiImageDB, list)
	if checkNotRevoked(u.seal, path) == nil {
		t.Fatal("revoked by the firmware, accepted")
	}
}

func TestCheckReturn(t *testing.T) {
	allowed := policy.Computer{}
	forbidden := policy.Computer{UpdateReturn: &policy.Setting[bool]{}}
	p := systemUpdatePolicy{currentVersion: "2026.12.2", trusted: make([]byte, 32)}
	for _, c := range []struct {
		name, version, boot string
		computer            policy.Computer
		ok                  bool
	}{
		{"before", "2026.12.1", "one", allowed, true},
		{"forbidden", "2026.12.1", "one", forbidden, false},
		{"another start", "2026.12.1", "two", allowed, false},
		{"unknown start", "2026.12.1", "", allowed, false},
		{"same", "2026.12.2", "one", allowed, false},
		{"newer", "2026.12.10", "one", allowed, false},
	} {
		b := isletupdate.Boot{Version: c.version, ReadyBoot: "one"}
		if err := p.checkReturn(t.Context(), b, c.computer, c.boot); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestPreviousSystem(t *testing.T) {
	root := t.TempDir()
	commit := strings.Repeat("a", 64)
	if err := os.MkdirAll(filepath.Join(root, "ostree"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "ostree", "root.a")
	if err := os.Symlink("deploy/osixia-atoll/deploy/"+commit+".0", link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		files []string
		want  string
	}{
		{[]string{runningBase + ".efi", beforeBase + ".efi"}, "1"},
		{[]string{runningBase + ".efi", beforeBase + "+1.efi"}, "1"},
		{[]string{runningBase + ".efi"}, ""},
		{[]string{runningBase + "+0-1.efi", beforeBase + ".efi"}, ""},
		{[]string{runningBase + ".efi", beforeBase + ".pending"}, ""},
		{[]string{runningBase + ".efi", beforeBase + "+0-1.efi"}, ""},
		{[]string{runningBase + ".efi", "osixia-atoll-1-b.efi"}, ""},
		{[]string{runningBase + ".efi", beforeBase + ".efi", "other.efi"}, ""},
	} {
		got, sum := previousSystem(bootFiles(t, c.files...), root, "b", "2")
		if got != c.want || (sum == commit) != (c.want != "") {
			t.Errorf("%v: %q %q", c.files, got, sum)
		}
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if got, _ := previousSystem(bootFiles(t, runningBase+".efi", beforeBase+".efi"), root, "b", "2"); got != "" {
		t.Error("offered without its deployment")
	}
}

// returnFixture runs the version 2 of the slot b, 1 in the other; its unit
// follows the state as systemReturnEntry does, on files.
type returnFixture struct {
	*systemReturn
	dir      string
	rules    policy.Computer
	open     bool
	busy     error
	applyErr error
	// during runs once the unit has read the configuration.
	during  func()
	applied int
}

func newReturnFixture(t *testing.T) *returnFixture {
	t.Helper()
	f := &returnFixture{dir: bootFiles(t, beforeBase+".efi", runningBase+".efi"), open: true}
	u := &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json")), runningSlot: "b", runningVersion: "2",
		now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	if err := u.state.Installed(time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	s := newSystemReturn(&systemOperations{}, u, func() policy.Computer { return f.rules }, func() string { return "lucie" }, func() {})
	s.previous = func(context.Context) (string, string) { return "1", strings.Repeat("a", 64) }
	s.boot = func() string { return "one" }
	s.idle = func(context.Context) error { return f.busy }
	s.wait = time.Millisecond
	s.published = func(b isletupdate.Boot) bool { return returnPublished(f.dir, b, "b") }
	s.apply = func(context.Context) error {
		f.applied++
		b := s.state.Boot()
		if b.Withdrawn {
			return withdrawReturn(f.dir, beforeBase, runningBase, b.ReadyBoot == "one")
		}
		if f.applyErr != nil {
			return f.applyErr
		}
		if f.during != nil {
			f.during()
		}
		return publishReturn(f.dir, beforeBase+".efi", beforeBase, runningBase)
	}
	f.systemReturn = s
	return f
}

func (f *returnFixture) call(t *testing.T, ctx context.Context, action agentv1.Action, version string) string {
	t.Helper()
	call := withSystemReturn(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			t.Fatal(r.Action)
		}
		return &agentv1.Response{}
	}, f.systemReturn, func() bool { return f.open })
	return call(ctx, &agentv1.Request{Action: action, SystemUpdateVersion: version}).Error
}

func (f *returnFixture) untouched(t *testing.T) {
	t.Helper()
	wantFiles(t, f.dir, beforeBase+".efi", runningBase+".efi")
	if b := f.state.Boot(); b.Version != "" {
		t.Fatalf("left recorded: %+v", b)
	}
}

const (
	askReturn      = agentv1.Action_ACTION_RETURN_SYSTEM
	withdrawAction = agentv1.Action_ACTION_WITHDRAW_SYSTEM_RETURN
)

func TestReturnAskedAndWithdrawn(t *testing.T) {
	f := newReturnFixture(t)
	wantLines(t, journalLines(t, "system-return", func() {
		if e := f.call(t, t.Context(), askReturn, "1"); e != "" {
			t.Fatal(e)
		}
	}), "system-return session=lucie version=1 from=2")
	wantFiles(t, f.dir, beforeBase+"+1.efi", runningBase+"+0.efi")
	if b := f.state.Boot(); !b.Returning() || b.Version != "1" || b.Slot != "a" || b.From != "2" {
		t.Fatalf("%+v", b)
	}
	if f.state.Ready("3", strings.Repeat("c", 64), "a") == nil {
		t.Fatal("its slot given to an update meanwhile")
	}
	if e := f.call(t, t.Context(), withdrawAction, ""); e != "" {
		t.Fatal(e)
	}
	f.untouched(t)
	applied := f.applied
	if e := f.call(t, t.Context(), withdrawAction, ""); e != "" || f.applied != applied {
		t.Fatal("nothing to withdraw:", e)
	}
}

func TestReturnRefused(t *testing.T) {
	forbidden := &policy.Setting[bool]{}
	for name, c := range map[string]struct {
		edit    func(*returnFixture)
		version string
		want    string
		reason  string
	}{
		"administrator": {func(f *returnFixture) { f.rules.UpdateReturn = forbidden }, "1", "par l’administrateur", "refused"},
		"organisation": {func(f *returnFixture) {
			f.rules = policy.Computer{UpdateReturn: forbidden, Locked: map[string]policy.Lock{"updateReturn": policy.LockAll}}
		}, "1", "par votre organisation", "refused"},
		"another version": {func(*returnFixture) {}, "0", "plus disponible", "changed"},
		"none":            {func(f *returnFixture) { f.previous = func(context.Context) (string, string) { return "", "" } }, "1", "plus disponible", "changed"},
		"preparation":     {func(f *returnFixture) { f.busy = errors.New("active") }, "1", "déjà en cours", "running"},
		"unit refuses":    {func(f *returnFixture) { f.applyErr = errors.New("revoked") }, "1", "garde la version actuelle", "refused"},
		"forbidden meanwhile": {func(f *returnFixture) {
			f.during = func() { f.rules.UpdateReturn = forbidden }
		}, "1", "par l’administrateur", "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReturnFixture(t)
			c.edit(f)
			wantLines(t, journalLines(t, "update-failed", func() {
				if e := f.call(t, t.Context(), askReturn, c.version); !strings.Contains(e, c.want) {
					t.Fatalf("%q", e)
				}
			}), "update-failed what=system step=return version="+c.version+" reason="+c.reason)
			f.untouched(t)
		})
	}
	f := newReturnFixture(t)
	f.open = false
	if f.call(t, t.Context(), askReturn, "1") == "" {
		t.Fatal("space closed")
	}
	f.untouched(t)
	// An added session has none.
	none := withSystemReturn(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, nil, func() bool { return true })
	if none(t.Context(), &agentv1.Request{Action: askReturn}).Error == "" {
		t.Fatal("added session")
	}
	// The interface gone before the end: nobody would restart.
	f = newReturnFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.during = cancel
	if f.call(t, ctx, askReturn, "1") == "" {
		t.Fatal("caller gone")
	}
	f.untouched(t)
}

// A return cut, or that the computer did not take, is withdrawn at the
// start of the agent; one forbidden since, at once; one under trial is left
// to its start.
func TestReturnSettled(t *testing.T) {
	f := newReturnFixture(t)
	if err := f.state.Return(time.Unix(1_800_000_000, 0), "1", strings.Repeat("a", 64), "a", "2", "zero"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(f.dir, beforeBase+".efi"), filepath.Join(f.dir, beforeBase+"+1.efi")); err != nil {
		t.Fatal(err)
	}
	f.settle(t.Context(), true)
	f.untouched(t)

	if e := f.call(t, t.Context(), askReturn, "1"); e != "" {
		t.Fatal(e)
	}
	f.settle(t.Context(), false)
	if !f.state.Boot().Returning() {
		t.Fatal("withdrawn though allowed")
	}
	f.rules.UpdateReturn = &policy.Setting[bool]{}
	// Even while a search runs.
	_, end, _ := f.ops.begin(t.Context(), time.Minute, false)
	time.AfterFunc(20*time.Millisecond, end)
	f.settle(t.Context(), false)
	f.untouched(t)

	f = newReturnFixture(t)
	if e := f.call(t, t.Context(), askReturn, "1"); e != "" {
		t.Fatal(e)
	}
	f.running = func() (string, string) { return "a", "1" }
	f.settle(t.Context(), true)
	if b := f.state.Boot(); !b.Returning() || b.Withdrawn {
		t.Fatalf("a trial withdrawn: %+v", b)
	}
}

// A withdrawal the unit could not do is kept, and taken up again.
func TestReturnWithdrawalKept(t *testing.T) {
	f := newReturnFixture(t)
	if e := f.call(t, t.Context(), askReturn, "1"); e != "" {
		t.Fatal(e)
	}
	apply := f.apply
	f.apply = func(context.Context) error { return errors.New("refused") }
	if f.call(t, t.Context(), withdrawAction, "") == "" {
		t.Fatal("said withdrawn")
	}
	if b := f.state.Boot(); !b.Withdrawn {
		t.Fatalf("%+v", b)
	}
	f.apply = apply
	f.settle(t.Context(), true)
	f.untouched(t)
}

// While a return waits for the restart, no update is prepared in its slot.
func TestReturnHoldsPreparation(t *testing.T) {
	ops := systemOperations{returning: func() bool { return true }}
	call := ops.wrap(t.Context(), func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, true,
		func() bool { return true }, nil, func() []string { return nil }, func() bool { return false }, func() policy.Computer { return policy.Computer{} }, nil)
	r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE, SystemUpdateVersion: "3"})
	if !strings.Contains(r.Error, "prochain démarrage") {
		t.Fatal(r.Error)
	}
}

// The version left never comes back by itself, long after and the return
// forbidden since; a newer one does. The MDM sees it missing.
func TestLeftVersionNotOffered(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	u := isletUpdates{systemRequired: true, state: isletupdate.OpenState(filepath.Join(t.TempDir(), "state")),
		now: func() time.Time { return now }}
	commit := strings.Repeat("a", 64)
	for _, err := range []error{
		u.state.Installed(now.Add(-time.Hour)),
		u.state.Return(now, "1", commit, "a", "2", "one"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	mdm := func() string {
		got := mdmStateSources{updates: u.state}.update()
		if got == nil {
			return ""
		}
		if got.Status != mdmreportv1.UpdateStatus_UPDATE_STATUS_AVAILABLE {
			t.Fatalf("%+v", got)
		}
		return got.Version
	}
	if got := mdm(); got != "" {
		t.Fatal("a return told as an update:", got)
	}
	if err := u.state.BootResult(now, commit, true); err != nil {
		t.Fatal(err)
	}
	offer := func(version string) string {
		t.Helper()
		if err := u.scheduleSystem(version, false); err != nil {
			t.Fatal(err)
		}
		return u.state.SystemOffer()
	}
	if got := offer("2"); got != "" || mdm() != "2" {
		t.Fatal("came back at once:", got, mdm())
	}
	if got := offer("3"); got != "3" {
		t.Fatal("newer version withheld")
	}
	now = now.Add(10 * 365 * 24 * time.Hour)
	if got := offer("2"); got != "" || mdm() != "2" {
		t.Fatal("came back long after:", got, mdm())
	}
}

// protected is an administrator mode with a code, closed.
func protected(t *testing.T) *admin.Admin {
	t.Helper()
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode(returnCode); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	return a
}

const returnCode = "une phrase assez longue"

// The return is asked and given up by the administrator alone.
func TestReturnReserved(t *testing.T) {
	f, a := newReturnFixture(t), protected(t)
	call := withAdmin(withSystemReturn(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, f.systemReturn, func() bool { return true }), a)
	ask := func(action agentv1.Action) string {
		return call(t.Context(), &agentv1.Request{Action: action, SystemUpdateVersion: "1"}).Error
	}
	if ask(askReturn) != errReserved.Error() {
		t.Fatal("asked by anyone")
	}
	f.untouched(t)
	if err := a.Unlock(returnCode); err != nil {
		t.Fatal(err)
	}
	if e := ask(askReturn); e != "" || !f.state.Boot().Returning() {
		t.Fatal("refused to the administrator:", e)
	}
	a.Lock()
	if ask(withdrawAction) != errReserved.Error() || !f.state.Boot().Returning() {
		t.Fatal("given up by anyone")
	}
	if err := a.Unlock(returnCode); err != nil {
		t.Fatal(err)
	}
	if e := ask(withdrawAction); e != "" {
		t.Fatal(e)
	}
	f.untouched(t)
}

// The version left aside, by a return or its start having failed, is
// prepared again for the administrator alone, from the network or a key.
func TestLeftVersionReserved(t *testing.T) {
	commit := strings.Repeat("a", 64)
	now := time.Unix(1_800_000_000, 0)
	for name, leave := range map[string]func(*isletupdate.State) error{
		"return": func(s *isletupdate.State) error {
			return errors.Join(s.Return(now, "1", commit, "a", "2", "one"), s.BootResult(now, commit, true))
		},
		"failed": func(s *isletupdate.State) error {
			return errors.Join(s.Ready("2", commit, "b"), s.BootResult(now, commit, false))
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := protected(t)
			u := &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "state"))}
			if err := errors.Join(u.state.Installed(now), leave(u.state)); err != nil {
				t.Fatal(err)
			}
			// Past the check, this return stops the preparation.
			ops := systemOperations{withheld: withheldSystem(u, a), returning: func() bool { return true }}
			call := ops.wrap(t.Context(), func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, true,
				func() bool { return true }, func() *usbvm.Manager { return &usbvm.Manager{} }, func() []string { return nil }, func() bool { return false }, func() policy.Computer { return policy.Computer{} }, nil)
			prepare := func(version string, file *agentv1.UsbFile) bool {
				e := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE, SystemUpdateVersion: version, UsbFile: file}).Error
				if e != errSystemWithheld.Error() && !strings.Contains(e, "prochain démarrage") {
					t.Fatal(e)
				}
				return e != errSystemWithheld.Error()
			}
			if prepare("2", nil) || prepare("2", &agentv1.UsbFile{}) {
				t.Fatal("prepared again for anyone")
			}
			if !prepare("3", nil) {
				t.Fatal("the next version refused")
			}
			if err := a.Unlock(returnCode); err != nil {
				t.Fatal(err)
			}
			if !prepare("2", nil) || !prepare("2", &agentv1.UsbFile{}) {
				t.Fatal("refused to the administrator")
			}
		})
	}
}

// A version whose start failed never comes back by itself, unless its trial
// stopped because the state could not be copied: then once it can be.
func TestFailedVersionNotOffered(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	u := isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "state")), now: func() time.Time { return now },
		uncopied: func(version string) bool { return trialUncopied(dir, version) }}
	commit := strings.Repeat("a", 64)
	if err := errors.Join(u.state.Installed(now), u.state.Ready("2", commit, "b"), u.state.BootResult(now, commit, false)); err != nil {
		t.Fatal(err)
	}
	offer := func(version string) string {
		t.Helper()
		if err := u.scheduleSystem(version, false); err != nil {
			t.Fatal(err)
		}
		return u.state.SystemOffer()
	}
	now = now.Add(10 * 365 * 24 * time.Hour)
	if offer("2") != "" || offer("3") != "3" {
		t.Fatal("failed version offered again, or the next one withheld")
	}
	// The state cannot be copied: a file of it is too large.
	blocked := filepath.Join(dir, "persons.json")
	putState(t, dir, stateVersionFile, []byte("1\n"))
	if err := os.WriteFile(blocked, make([]byte, statecopy.MaxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if returnOf(dir, "2", true).prepare() == nil {
		t.Fatal("tried without a copy")
	}
	if offer("2") != "" {
		t.Fatal("tried again though the copy still fails")
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if offer("2") != "2" || offer("1.9") != "1.9" {
		t.Fatal("not tried again once the copy is possible")
	}
	if err := forgetUncopied(dir); err != nil {
		t.Fatal(err)
	}
	if offer("2") != "" {
		t.Fatal("a later failure taken for the copy")
	}
}

// A return never makes the computer wait for a restart.
func TestReturnNoRestartDelay(t *testing.T) {
	f := newInstallFixture(t)
	f.check(t, f.state.BootResult(f.at, f.commitOne, true))
	f.check(t, f.state.Return(f.at, "1", f.commitOne, "a", "2", f.bootID))
	f.at = f.at.Add(1000 * time.Hour)
	f.free(t, "return")
	f.check(t, f.state.BootResult(f.at, f.commitOne, true))
	f.at = f.at.Add(1000 * time.Hour)
	f.free(t, "version left aside")
}
