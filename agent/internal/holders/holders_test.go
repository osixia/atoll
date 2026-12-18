package holders

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

type step struct {
	f  Function
	to Holder
}

type fakeApplier struct {
	calls []step
	fail  map[step]bool
}

func (a *fakeApplier) Apply(_ context.Context, f Function, to Holder) error {
	a.calls = append(a.calls, step{f, to})
	if a.fail[step{f, to}] {
		return errors.New("not taken")
	}
	return nil
}

func everything(Function) Abilities { return Abilities{VM: true, Computer: true} }

func open(t *testing.T, mode Mode, current map[Function]Holder) (*Holders, *fakeApplier, *time.Time) {
	t.Helper()
	a := &fakeApplier{fail: map[step]bool{}}
	h, err := Open(filepath.Join(t.TempDir(), "holders.json"), mode, a, everything, current)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_000_000, 0)
	h.now = func() time.Time { return now }
	return h, a, &now
}

func holderOf(h *Holders, f Function) Holder {
	for _, s := range h.States() {
		if s.Function == f {
			return s.Holder
		}
	}
	return ""
}

func TestTrialConfirmedIsKept(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, USB, VM); err != nil {
		t.Fatal(err)
	}
	if err := h.Confirm(USB); err != nil {
		t.Fatal(err)
	}
	if holderOf(h, USB) != VM || !slices.Equal(a.calls, []step{{USB, VM}}) {
		t.Fatalf("holder %s, calls %v", holderOf(h, USB), a.calls)
	}
	// Read again: the confirmed holder comes back at the next session.
	again, err := Open(h.path, Session, a, everything, nil)
	if err != nil {
		t.Fatal(err)
	}
	again.SetSession(ctx, true)
	if holderOf(again, USB) != VM {
		t.Fatal("confirmed holder not applied again")
	}
	info, err := os.Stat(h.path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", info, err)
	}
}

func TestTrialUnconfirmedGoesBack(t *testing.T) {
	h, a, now := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, USB, VM); err != nil {
		t.Fatal(err)
	}
	if until := h.Expire(ctx); !until.Equal(now.Add(TrialDuration)) {
		t.Fatalf("trial ends at %v", until)
	}
	*now = now.Add(TrialDuration)
	h.Expire(ctx)
	if holderOf(h, USB) != Computer || !slices.Equal(a.calls, []step{{USB, VM}, {USB, Computer}}) {
		t.Fatalf("holder %s, calls %v", holderOf(h, USB), a.calls)
	}
	if err := h.Confirm(USB); !errors.Is(err, ErrNoTrial) {
		t.Fatalf("confirm after the end: %v", err)
	}
	// Nothing kept: a new start leaves the computer holding it.
	again, err := Open(h.path, Session, a, everything, nil)
	if err != nil {
		t.Fatal(err)
	}
	again.SetSession(ctx, true)
	if holderOf(again, USB) != Computer {
		t.Fatal("unconfirmed trial kept")
	}
}

func TestFailedApplyGoesBack(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	a.fail[step{Network, VM}] = true
	if err := h.Try(ctx, Network, VM); err == nil {
		t.Fatal("failed apply accepted")
	}
	if holderOf(h, Network) != Computer || !slices.Equal(a.calls, []step{{Network, VM}, {Network, Computer}}) {
		t.Fatalf("holder %s, calls %v", holderOf(h, Network), a.calls)
	}
	// No trial left behind.
	if err := h.Try(ctx, Network, VM); errors.Is(err, ErrBusy) {
		t.Fatal("trial left behind")
	}
}

func TestNeeds(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	// A step that fails stops the chain, told on the function asked.
	a.fail[step{USB, VM}] = true
	if err := h.Try(ctx, Bluetooth, VM); err == nil {
		t.Fatal("failed chain accepted")
	}
	if holderOf(h, USB) != Computer || holderOf(h, Bluetooth) != Computer {
		t.Fatalf("after a failure: %v", a.calls)
	}
	for _, s := range h.States() {
		if s.Function == Bluetooth && s.Failure == "" {
			t.Fatal("failure not told on the function asked")
		}
		if s.Pending {
			t.Fatalf("%s left pending", s.Function)
		}
	}
	// Back: those needing it first.
	delete(a.fail, step{USB, VM})
	if err := h.Try(ctx, USB, VM); err != nil {
		t.Fatal(err)
	}
	keep(t, h, USB)
	if err := h.Try(ctx, Bluetooth, VM); err != nil {
		t.Fatal(err)
	}
	a.calls = nil
	if err := h.Try(ctx, USB, Computer); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.calls, []step{{Bluetooth, Computer}, {USB, Computer}}) {
		t.Fatalf("back to the computer: %v", a.calls)
	}
}

// The Bluetooth asked with the USB devices on the computer: the USB first,
// waiting for its confirmation, the Bluetooth once confirmed.
func TestChainWaitsForTheConfirmation(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, Bluetooth, VM); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.calls, []step{{USB, VM}}) {
		t.Fatalf("before the confirmation: %v", a.calls)
	}
	var pending bool
	for _, s := range h.States() {
		pending = pending || s.Function == Bluetooth && s.Pending
	}
	if !pending {
		t.Fatal("Bluetooth not told as pending")
	}
	if err := h.Confirm(USB); err != nil {
		t.Fatal(err)
	}
	// The rest goes on in the background, under the lock of the changes.
	h.change.Lock()
	h.change.Unlock()
	for deadline := time.Now().Add(time.Second); holderOf(h, Bluetooth) != VM && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	if !slices.Equal(a.calls, []step{{USB, VM}, {Bluetooth, VM}}) {
		t.Fatalf("after the confirmation: %v", a.calls)
	}
}

// The USB devices given back to the computer with the Bluetooth protected:
// the Bluetooth VM stops first; cancelled, or left unconfirmed, the USB VM
// comes back, then the Bluetooth VM, kept as before.
func TestRevertUndoesTheWholeChain(t *testing.T) {
	for _, expire := range []bool{false, true} {
		h, a, now := open(t, Session, nil)
		ctx := context.Background()
		h.SetSession(ctx, true)
		for _, f := range []Function{USB, Bluetooth} {
			if err := h.Try(ctx, f, VM); err != nil {
				t.Fatal(err)
			}
			keep(t, h, f)
		}
		a.calls = nil
		if err := h.Try(ctx, USB, Computer); err != nil {
			t.Fatal(err)
		}
		if expire {
			*now = now.Add(TrialDuration)
			h.Expire(ctx)
		} else if err := h.Revert(ctx, USB); err != nil {
			t.Fatal(err)
		}
		want := []step{{Bluetooth, Computer}, {USB, Computer}, {USB, VM}, {Bluetooth, VM}}
		if !slices.Equal(a.calls, want) || holderOf(h, USB) != VM || holderOf(h, Bluetooth) != VM {
			t.Fatalf("expire %v: calls %v", expire, a.calls)
		}
		again, err := Open(h.path, Session, a, everything, nil)
		if err != nil {
			t.Fatal(err)
		}
		again.SetSession(ctx, true)
		if holderOf(again, Bluetooth) != VM {
			t.Fatalf("expire %v: Bluetooth not kept with its VM", expire)
		}
	}
}

func TestSessionClosedGivesEverythingBack(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	for _, f := range []Function{Network, USB, Bluetooth} {
		if err := h.Try(ctx, f, VM); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		keep(t, h, f)
	}
	a.calls = nil
	h.SetSession(ctx, false)
	// Those needing the others leave first.
	want := []step{{Bluetooth, Computer}, {USB, Computer}, {Network, Computer}}
	if !slices.Equal(a.calls, want) {
		t.Fatalf("closing: %v", a.calls)
	}
	if err := h.Try(ctx, Network, VM); !errors.Is(err, ErrClosed) {
		t.Fatalf("change outside the session: %v", err)
	}
	a.calls = nil
	h.SetSession(ctx, true)
	// The needed ones come back first, without a question.
	want = []step{{Network, VM}, {USB, VM}, {Bluetooth, VM}}
	if !slices.Equal(a.calls, want) {
		t.Fatalf("opening: %v", a.calls)
	}
}

func TestSessionClosedEndsTheTrial(t *testing.T) {
	h, _, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, USB, VM); err != nil {
		t.Fatal(err)
	}
	h.SetSession(ctx, false)
	h.SetSession(ctx, true)
	if holderOf(h, USB) != Computer {
		t.Fatal("trial outlived its session")
	}
}

func TestISOStartsWithTheVMsAndCannotGoBack(t *testing.T) {
	a := &fakeApplier{fail: map[step]bool{}}
	vmOnly := func(Function) Abilities { return Abilities{VM: true} }
	h, err := Open(filepath.Join(t.TempDir(), "holders.json"), ISO, a, vmOnly, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	h.Reconcile(ctx)
	for _, f := range Functions {
		if holderOf(h, f) != VM {
			t.Fatalf("%s not held by its VM", f)
		}
	}
	if err := h.Try(ctx, Bluetooth, Computer); !errors.Is(err, ErrComputerCan) {
		t.Fatalf("back to a computer without drivers: %v", err)
	}
	// A failing VM stays: the computer cannot hold it.
	a.calls = nil
	h.Failed(ctx, USB)
	if len(a.calls) != 0 || holderOf(h, USB) != VM {
		t.Fatalf("fallback without drivers: %v", a.calls)
	}
}

func TestFailedVMFallsBackWithItsDependents(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	for _, f := range []Function{USB, Bluetooth} {
		if err := h.Try(ctx, f, VM); err != nil {
			t.Fatal(err)
		}
		keep(t, h, f)
	}
	a.calls = nil
	h.Failed(ctx, USB)
	if !slices.Equal(a.calls, []step{{Bluetooth, Computer}, {USB, Computer}}) {
		t.Fatalf("fallback: %v", a.calls)
	}
	a.calls = nil
	h.Retry(ctx, USB)
	if !slices.Equal(a.calls, []step{{USB, VM}, {Bluetooth, VM}}) {
		t.Fatalf("retry: %v", a.calls)
	}
}

func TestLockedByPolicy(t *testing.T) {
	h, _, _ := open(t, Session, nil)
	ctx := context.Background()
	h.Lock(Network, VM)
	h.SetSession(ctx, true)
	if holderOf(h, Network) != VM {
		t.Fatal("imposed VM not applied")
	}
	if err := h.Try(ctx, Network, Computer); !errors.Is(err, ErrLocked) || err.Error() != "Réglé par l’administrateur." {
		t.Fatalf("leaving an imposed VM: %v", err)
	}
	// Locked by the MDM: said so, never its name (ARCHITECTURE.md 8.2).
	h.SetLockedBy(policy.SetByOrganization)
	if err := h.Try(ctx, Network, Computer); !errors.Is(err, ErrLocked) || err.Error() != "Réglé par votre organisation." {
		t.Fatalf("leaving a VM the MDM imposes: %v", err)
	}
}

// The computer imposed: the function goes back and stays, its group cannot
// be isolated; on a computer that cannot hold it, the VM keeps it.
func TestLockedOnTheComputer(t *testing.T) {
	ctx := context.Background()
	h, _, _ := open(t, Session, nil)
	h.SetSession(ctx, true)
	apply, err := h.StartGroup(DevicesGroup, VM)
	if err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx); err != nil {
		t.Fatal(err)
	}
	keep(t, h, USB)
	// The Bluetooth follows in the background, under the lock of the
	// changes.
	for deadline := time.Now().Add(time.Second); holderOf(h, Bluetooth) != VM && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	h.change.Lock()
	h.change.Unlock()
	if holderOf(h, Bluetooth) != VM {
		t.Fatal("devices not apart")
	}
	h.Lock(USB, Computer)
	h.Lock(Bluetooth, Computer)
	h.Reconcile(ctx)
	if holderOf(h, USB) != Computer || holderOf(h, Bluetooth) != Computer {
		t.Fatal("imposed computer not applied")
	}
	if _, err := h.StartGroup(DevicesGroup, VM); !errors.Is(err, ErrLocked) {
		t.Fatalf("isolating an imposed computer: %v", err)
	}
	h.abilities = func(f Function) Abilities { return Abilities{VM: true} }
	if h.imposed(USB) != "" {
		t.Fatal("the computer imposed where it cannot hold the USB")
	}
}

func TestOneChangeAtATime(t *testing.T) {
	h, _, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, USB, VM); err != nil {
		t.Fatal(err)
	}
	if err := h.Try(ctx, Network, VM); !errors.Is(err, ErrBusy) {
		t.Fatalf("second trial: %v", err)
	}
}

func TestInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holders.json")
	for _, content := range []string{
		`{"version":2}`,
		`{"version":1,"confirmed":{"camera":"vm"}}`,
		`{"version":1,"confirmed":{"usb":"guest"}}`,
		`{"version":1,"other":true}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, Session, &fakeApplier{}, everything, nil); err == nil {
			t.Fatalf("accepted %s", content)
		}
	}
}

func TestGiveBack(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.Lock(Network, VM)
	h.SetSession(ctx, true)
	if holderOf(h, Network) != VM {
		t.Fatal("imposed VM not applied")
	}
	for _, f := range []Function{USB, Bluetooth} {
		if err := h.Try(ctx, f, VM); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		keep(t, h, f)
	}
	a.calls = nil
	if err := h.GiveBack(ctx); err != nil {
		t.Fatal(err)
	}
	// The network VM, imposed, stays.
	if !slices.Equal(a.calls, []step{{Bluetooth, Computer}, {USB, Computer}}) {
		t.Fatalf("give back: %v", a.calls)
	}
	again, err := Open(h.path, Session, a, everything, nil)
	if err != nil {
		t.Fatal(err)
	}
	again.SetSession(ctx, true)
	for _, f := range []Function{USB, Bluetooth} {
		if holderOf(again, f) != Computer {
			t.Fatalf("%s taken again after give back", f)
		}
	}
}

func TestNeededStaysWhileItsDependentCannotGo(t *testing.T) {
	h, a, _ := open(t, Session, map[Function]Holder{USB: VM, Bluetooth: VM})
	ctx := context.Background()
	h.confirmed = map[Function]Holder{USB: VM, Bluetooth: VM}
	h.SetSession(ctx, true)
	a.fail[step{Bluetooth, Computer}] = true
	a.calls = nil
	h.SetSession(ctx, false)
	if !slices.Equal(a.calls, []step{{Bluetooth, Computer}}) {
		t.Fatalf("the USB VM left under the Bluetooth VM: %v", a.calls)
	}
}

func TestFormerInstallationKeepsItsVMs(t *testing.T) {
	h, a, _ := open(t, Session, map[Function]Holder{Network: VM})
	ctx := context.Background()
	h.SetSession(ctx, true)
	if len(a.calls) != 0 || holderOf(h, Network) != VM {
		t.Fatalf("the VMs given by agent.env left at the first session: %v", a.calls)
	}
}

// A holders file of a former version names the private networks and the
// filtering, which always have their VM: ignored, the rest kept.
func TestRetiredFunctionsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holders.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"confirmed":{"tunnels":"vm","filtering":"computer","usb":"vm"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	confirmed, err := Confirmed(path)
	if err != nil || len(confirmed) != 1 || confirmed[USB] != VM {
		t.Fatalf("%v %v", confirmed, err)
	}
}

func TestStartAnswersAtOnce(t *testing.T) {
	h, a, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	apply, err := h.Start(Network, VM)
	if err != nil {
		t.Fatal(err)
	}
	// Changing: a trial without its end yet, and nothing else may start.
	s := h.States()[0]
	if s.Function != Network || s.Trial == nil || !s.Trial.Until.IsZero() {
		t.Fatalf("not changing: %+v", s)
	}
	if _, err := h.Start(USB, VM); !errors.Is(err, ErrBusy) {
		t.Fatalf("second start: %v", err)
	}
	a.fail[step{Network, VM}] = true
	if err := apply(ctx); err == nil {
		t.Fatal("failure lost")
	}
	if s := h.States()[0]; s.Failure == "" || s.Trial != nil || s.Holder != Computer {
		t.Fatalf("failure not told: %+v", s)
	}
	delete(a.fail, step{Network, VM})
	apply, err = h.Start(Network, VM)
	if err != nil {
		t.Fatal(err)
	}
	if s := h.States()[0]; s.Failure != "" {
		t.Fatal("former failure kept by a new trial")
	}
	if err := apply(ctx); err != nil {
		t.Fatal(err)
	}
}

// keep confirms the trial of f where one waits: the USB devices only.
func keep(t *testing.T, h *Holders, f Function) {
	t.Helper()
	if err := h.Confirm(f); err != nil && !(errors.Is(err, ErrNoTrial) && !asksConfirmation[f]) {
		t.Fatal(err)
	}
}

// A change of a function the person need not confirm is kept once applied.
func TestKeptWithoutConfirmation(t *testing.T) {
	h, _, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, Network, VM); err != nil {
		t.Fatal(err)
	}
	if s := h.States()[0]; s.Trial != nil || s.Holder != VM {
		t.Fatalf("waits for a confirmation: %+v", s)
	}
	again, err := Open(h.path, Session, &fakeApplier{}, everything, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.confirmed[Network] != VM {
		t.Fatal("not kept")
	}
}

func TestGiveAllBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holders.json")
	if err := GiveAllBack(path); err != nil {
		t.Fatal(err)
	}
	confirmed, err := Confirmed(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range Functions {
		if confirmed[f] != Computer {
			t.Fatalf("%s: %s", f, confirmed[f])
		}
	}
	if none, err := Confirmed(filepath.Join(t.TempDir(), "absent.json")); err != nil || len(none) != 0 {
		t.Fatalf("without a file: %v %v", none, err)
	}
}

// The Bluetooth VM is not proposed when the USB VM, which gives it its
// adapter, cannot run.
func TestBluetoothVMNotProposedWithoutUSBVM(t *testing.T) {
	noUSB := func(f Function) Abilities {
		if f == USB {
			return Abilities{Computer: true, WhyNotVM: "non"}
		}
		return everything(f)
	}
	h, err := Open(filepath.Join(t.TempDir(), "holders.json"), Session, &fakeApplier{fail: map[step]bool{}}, noUSB, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range h.States() {
		if s.Function == Bluetooth && (s.Abilities.VM || !strings.Contains(s.Abilities.WhyNotVM, "l’USB")) {
			t.Fatalf("Bluetooth VM proposed without USB VM: %+v", s.Abilities)
		}
	}
}

// A group goes whole: toward the VMs, as much of it as this computer can
// isolate; toward the computer, all of it.
func TestGroup(t *testing.T) {
	ctx := context.Background()
	group := func(h *Holders, g Group, to Holder) error {
		apply, err := h.StartGroup(g, to)
		if err != nil {
			return err
		}
		return apply(ctx)
	}
	h, a, _ := open(t, Session, nil)
	h.SetSession(ctx, true)
	if err := group(h, NetworkGroup, VM); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.calls, []step{{Network, VM}}) {
		t.Fatalf("calls %v", a.calls)
	}
	if err := group(h, NetworkGroup, VM); !errors.Is(err, ErrSame) {
		t.Fatalf("again: %v", err)
	}
	a.calls = nil
	if err := group(h, NetworkGroup, Computer); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.calls, []step{{Network, Computer}}) {
		t.Fatalf("back: %v", a.calls)
	}
	// The Bluetooth cannot be isolated: the rest of the group still is.
	h.abilities = func(f Function) Abilities {
		if f == Bluetooth {
			return Abilities{Computer: true, WhyNotVM: "Pas d’adaptateur."}
		}
		return everything(f)
	}
	a.calls = nil
	if err := group(h, DevicesGroup, VM); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.calls, []step{{USB, VM}}) {
		t.Fatalf("without the Bluetooth: %v", a.calls)
	}
	keep(t, h, USB)
	if err := group(h, DevicesGroup, Computer); err != nil {
		t.Fatal(err)
	}
	keep(t, h, USB)
	// Nothing possible: why the most basic cannot.
	h.abilities = func(f Function) Abilities { return Abilities{Computer: true, WhyNotVM: "Pas installée."} }
	if err := group(h, DevicesGroup, VM); err == nil || err.Error() != "Pas installée." {
		t.Fatalf("nothing possible: %v", err)
	}
	if _, err := h.StartGroup("other", VM); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown group: %v", err)
	}
}

// The groups cover every function once, as the policy names them.
func TestGroupsCoverTheFunctions(t *testing.T) {
	var all []Function
	for _, g := range []Group{NetworkGroup, DevicesGroup} {
		all = append(all, Groups[g]...)
		for _, f := range Groups[g] {
			for n := range neededBy(f) {
				if !slices.Contains(Groups[g], n) {
					t.Errorf("%s needs %s, of another group", f, n)
				}
			}
		}
	}
	slices.Sort(all)
	want := slices.Clone(Functions)
	slices.Sort(want)
	if !slices.Equal(all, want) {
		t.Fatalf("groups %v", all)
	}
	for g, list := range policy.ProtectionGroups {
		if len(list) != len(Groups[Group(g)]) {
			t.Errorf("group %s of the policy", g)
		}
		for i, f := range list {
			if Groups[Group(g)][i] != Function(f) {
				t.Errorf("group %s of the policy: %v", g, list)
			}
		}
	}
}

// The choices of this computer, confirmed by its administrator, come before
// the default of the configuration, which comes before the mode, in an
// added session, from one start to the next; what osixia-atoll recover gave
// back stands until a choice is confirmed again.
func TestChoicesOfTheComputer(t *testing.T) {
	h, _, _ := open(t, Session, nil)
	h.mu.Lock()
	h.sessionOpen = true
	h.mu.Unlock()
	wanted := func(h *Holders, f Function) Holder {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.wanted(f)
	}
	if wanted(h, USB) != Computer {
		t.Fatal("added session without choice: not on the computer")
	}
	h.SetDefault(USB, VM)
	if wanted(h, USB) != VM {
		t.Fatal("default of the configuration not followed")
	}
	confirm := func(h *Holders, to Holder) {
		t.Helper()
		h.mu.Lock()
		h.trial = &Trial{Function: USB, From: h.current[USB], To: to, Until: time.Now().Add(time.Hour)}
		h.mu.Unlock()
		if err := h.Confirm(USB); err != nil {
			t.Fatal(err)
		}
	}
	confirm(h, Computer)
	if wanted(h, USB) != Computer {
		t.Fatal("choice of the computer not followed")
	}
	confirm(h, VM)
	again, err := Open(h.path, Session, &fakeApplier{fail: map[step]bool{}}, everything, nil)
	if err != nil || again.confirmed[USB] != VM {
		t.Fatalf("choice of the computer lost at the next start: %v", err)
	}
	if err := GiveAllBack(h.path); err != nil {
		t.Fatal(err)
	}
	back, err := Open(h.path, Session, &fakeApplier{fail: map[step]bool{}}, everything, nil)
	if err != nil || back.confirmed[USB] != Computer || !back.givenBack {
		t.Fatalf("recover: %v", err)
	}
	back.mu.Lock()
	back.sessionOpen = true
	back.mu.Unlock()
	if wanted(back, USB) != Computer {
		t.Fatal("what recover gave back not followed")
	}
	confirm(back, VM)
	if back.givenBack || back.confirmed[USB] != VM {
		t.Fatal("a choice did not end what recover left")
	}
}

// Our ISO imposes its VMs (ARCHITECTURE.md 11.6.5): neither the default of
// the configuration, nor a choice confirmed before, nor what osixia-atoll
// recover wrote gives a function to the computer, open or not, and going
// back is never proposed.
func TestISOImposesTheVMs(t *testing.T) {
	h, _, _ := open(t, ISO, nil)
	wanted := func(h *Holders, f Function) Holder {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.wanted(f)
	}
	h.SetDefault(USB, Computer)
	h.SetOpened(true)
	if wanted(h, USB) != VM {
		t.Fatal("the default of the configuration followed")
	}
	if err := h.Try(context.Background(), USB, Computer); err == nil {
		t.Fatal("going back proposed")
	}
	for _, s := range h.States() {
		if s.Abilities.Computer {
			t.Fatalf("%s: the computer said able", s.Function)
		}
	}
	if err := GiveAllBack(h.path); err != nil {
		t.Fatal(err)
	}
	back, err := Open(h.path, ISO, &fakeApplier{fail: map[step]bool{}}, everything, nil)
	if err != nil {
		t.Fatal(err)
	}
	back.SetOpened(true)
	if wanted(back, USB) != VM {
		t.Fatal("what recover wrote followed")
	}
}

func TestGiveBackIncomplete(t *testing.T) {
	h, a, _ := open(t, Session, map[Function]Holder{USB: VM, Bluetooth: VM})
	ctx := context.Background()
	h.confirmed = map[Function]Holder{USB: VM, Bluetooth: VM}
	h.SetSession(ctx, true)
	a.fail[step{Bluetooth, Computer}] = true
	if err := h.GiveBack(ctx); err != ErrIncomplete || holderOf(h, USB) != VM {
		t.Fatalf("incomplete handback: %v", err)
	}
	delete(a.fail, step{Bluetooth, Computer})
	if err := h.GiveBack(ctx); err != nil || holderOf(h, USB) != Computer {
		t.Fatalf("retry: %v", err)
	}
}

func TestGiveBackDuringChange(t *testing.T) {
	h, _, _ := open(t, Session, nil)
	h.SetSession(t.Context(), true)
	apply, err := h.Start(USB, VM)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.GiveBack(t.Context()); err != ErrBusy {
		t.Fatalf("concurrent recovery: %v", err)
	}
	if err := apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := h.GiveBack(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, state := range h.States() {
		if state.Pending || state.Trial != nil || state.Holder != Computer {
			t.Fatalf("state after recovery: %+v", state)
		}
	}
}
