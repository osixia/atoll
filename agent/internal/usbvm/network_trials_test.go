package usbvm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func TestNetworkTrialsDockSwapWhilePreparing(t *testing.T) {
	mode := policy.LendAsk
	m := lendManager(t, &mode)
	first, second := dock(), dock()
	first.Serial, second.Serial = "one", "two"
	ready := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	lendDevice = func(_ context.Context, _ uint32, _ string, _ lentIdentity, _ LentNetwork, attach func(int, uintptr, uint32, uint32) error) ([]string, error) {
		close(ready)
		<-release
		err := attach(3, 0, 1, 1)
		done <- err
		return nil, err
	}
	m.set(true, []*usbvmv1.Device{first})
	if err := m.Lend(refOf(m, first.BusId), false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("preparation not started")
	}
	m.set(true, []*usbvmv1.Device{second})
	close(release)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("old authorization survived replacement: %v", err)
	}
	lendState(t, m, LendWaiting)
	if data, err := os.ReadFile(filepath.Join(vhciRoot, "attach")); err != nil || len(data) != 0 {
		t.Fatal("unexpected attach", err)
	}
}

func TestNetworkTrialsDockApprovalAcrossAccounts(t *testing.T) {
	mode := policy.LendAsk
	m := lendManager(t, &mode)
	first, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	m.LendMemory = NewLendMemory(first)
	d := dock()
	d.Serial = "one"
	m.set(true, []*usbvmv1.Device{d})
	if err := m.Lend(refOf(m, d.BusId), true); err != nil {
		t.Fatal(err)
	}
	lendState(t, m, LendLent)
	reopen := func(files personaldir.Files) {
		m.set(true, nil)
		m.LendMemory.Reload(files)
		m.LendPolicyChanged()
		m.set(true, []*usbvmv1.Device{d})
	}
	reopen(second)
	lendState(t, m, LendWaiting)
	if len(m.LendMemory.List()) != 0 {
		t.Fatal("approval shared across accounts")
	}
	reopen(first)
	lendState(t, m, LendLent)
	m.set(true, nil)
}

type trialPointer struct {
	fakeReplay
	closed bool
}

func (p *trialPointer) close() { p.closed = true }

func TestNetworkTrialsMouseButtonDuringKeyboardAdmission(t *testing.T) {
	events := 0
	var pointer *trialPointer
	m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		pointer = &trialPointer{fakeReplay: fakeReplay{&events}}
		return pointer, nil
	}}
	wait := fakeClock(m)
	send := func(msg *usbvmv1.InputMessage) {
		t.Helper()
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	start := usbKeyboard("1-1", "start")
	m.set(true, []*usbvmv1.Device{start})
	send(announce(1, start.BusId, usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
	wait(bootCalm)
	group := []*usbvmv1.Device{start, usbKeyboard("1-2", "hub"), usbKeyboard("1-2.1", "mouse")}
	m.set(true, group)
	send(announce(2, "1-2.1", usbvmv1.InputKind_INPUT_KIND_MOUSE))
	button := keys(2)
	button.GetEvents().Events[0].Code = 0x110 // BTN_LEFT
	send(button)
	if pointer == nil || events == 0 {
		t.Fatal("no initial button press")
	}
	previous, before := pointer, events
	wait(time.Minute)
	kbd := usbKeyboard("1-2.2", "new")
	m.set(true, append(group, kbd))
	send(announce(3, kbd.BusId, usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
	button.GetEvents().Events[0].Value = 0
	send(button)
	if !previous.closed || events != before {
		t.Fatal("held pointer not destroyed on blocked button release")
	}
	if err := m.Refuse(refOf(m, kbd.BusId)); err != nil {
		t.Fatal(err)
	}
	send(button)
	if events != before {
		t.Fatal("refusal released pointer")
	}
	send(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Removed{Removed: &usbvmv1.InputRemoved{Id: 3}}})
	m.set(true, group)
	button.GetEvents().Events[0].Value = 1
	send(button)
	if pointer == previous || pointer.closed || events <= before {
		t.Fatal("pointer not recreated after keyboard removal")
	}
}
