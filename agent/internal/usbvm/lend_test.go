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
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/policy"
)

// dock is a DisplayLink chip, with its sound and network functions.
func dock() *usbvmv1.Device {
	return &usbvmv1.Device{BusId: "4-1.1", VendorId: 0x17e9, ProductId: 0x4307, Interfaces: []*usbvmv1.Interface{{Class: 0xff}, {Class: 0x01, Subclass: 1}, {Class: 0x02, Subclass: 0x0d}}}
}

// lendManager is a Manager whose lendings take port 3 of a vhci_hcd in a
// temporary directory, under the policy mode points to.
func lendManager(t *testing.T, mode *policy.Lend) *Manager {
	root := t.TempDir()
	oldRoot, oldLend := vhciRoot, lendDevice
	t.Cleanup(func() { vhciRoot, lendDevice = oldRoot, oldLend })
	vhciRoot = root
	// The files of sysfs are there already: written with mode 0, a new one
	// could not be read back.
	for _, name := range []string{"attach", "detach"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lendDevice = func(_ context.Context, _ uint32, _ string, _ lentIdentity, _ LentNetwork, attach func(int, uintptr, uint32, uint32) error) ([]string, error) {
		return nil, attach(3, 0, 1, 1)
	}
	return &Manager{Passes: allPass, LendMode: func() policy.Lend { return *mode }}
}

func lendState(t *testing.T, m *Manager, want LendState) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := m.Lendings()["4-1.1"].State
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("lending %q, want %q", got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLendAsked(t *testing.T) {
	mode := policy.LendAsk
	m := lendManager(t, &mode)
	keyboard := &usbvmv1.Device{BusId: "3-2", VendorId: 0x046d, Interfaces: []*usbvmv1.Interface{{Class: 0x03, Subclass: 1, Protocol: 1}}}
	m.set(true, []*usbvmv1.Device{dock(), keyboard})
	if l := m.Lendings(); len(l) != 1 {
		t.Fatalf("lendings %v", l)
	}
	lendState(t, m, LendWaiting)
	if err := m.Lend(refOf(m, "4-1.1"), false); err != nil {
		t.Fatal(err)
	}
	lendState(t, m, LendLent)
	// Lent, it serves no islet.
	if err := m.Attach("4-1.1", "debian"); err == nil {
		t.Fatal("a device lent given to an islet")
	}
	if err := m.Unlend(refOf(m, "4-1.1")); err != nil {
		t.Fatal(err)
	}
	lendState(t, m, LendIgnored)
	if detached, _ := os.ReadFile(filepath.Join(vhciRoot, "detach")); string(detached) != "3" {
		t.Fatalf("port let go: %q", detached)
	}
	// Plugged in again, it is asked about again.
	m.set(true, []*usbvmv1.Device{keyboard})
	if len(m.Lendings()) != 0 {
		t.Fatal("a device unplugged kept its lending")
	}
	m.set(true, []*usbvmv1.Device{dock()})
	lendState(t, m, LendWaiting)
}

func TestLendPolicy(t *testing.T) {
	mode := policy.LendNever
	m := lendManager(t, &mode)
	m.set(true, []*usbvmv1.Device{dock()})
	lendState(t, m, LendRefused)
	if err := m.Lend(refOf(m, "4-1.1"), false); err == nil {
		t.Fatal("lent against the policy")
	}
	// Always: lent at once, without a question.
	mode = policy.LendAlways
	m.LendPolicyChanged()
	lendState(t, m, LendLent)
	// Never again: the lending ends at once.
	os.WriteFile(filepath.Join(vhciRoot, "detach"), nil, 0o644)
	mode = policy.LendNever
	m.LendPolicyChanged()
	lendState(t, m, LendRefused)
	if detached, _ := os.ReadFile(filepath.Join(vhciRoot, "detach")); string(detached) != "3" {
		t.Fatalf("port let go: %q", detached)
	}
}

func TestLendEndsWithTheVM(t *testing.T) {
	mode := policy.LendAlways
	m := lendManager(t, &mode)
	m.set(true, []*usbvmv1.Device{dock()})
	lendState(t, m, LendLent)
	// The VM stops: the lending ends, and is decided anew once it is back.
	m.set(false, nil)
	if len(m.Lendings()) != 0 {
		t.Fatal("a lending outlived its VM")
	}
	if detached, _ := os.ReadFile(filepath.Join(vhciRoot, "detach")); string(detached) != "3" {
		t.Fatalf("port let go: %q", detached)
	}
}

// The computer that cannot drive the device refuses it, and says why.
func TestLendCannot(t *testing.T) {
	mode := policy.LendAlways
	m := lendManager(t, &mode)
	m.CanLend = func() string { return "pilote DisplayLink absent" }
	m.set(true, []*usbvmv1.Device{dock()})
	if l := m.Lendings()["4-1.1"]; l.State != LendRefused || l.Reason != "pilote DisplayLink absent" {
		t.Fatalf("lending %+v", l)
	}
}

// The answer of the VM is untrusted: out of bounds, refused.
func TestReadLent(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	go func() {
		defer w.Close()
		_ = frame.Write(w, &usbvmv1.Lent{BusNum: 1, DevNum: 200, Speed: 5}, MaxFrame)
	}()
	if _, err := readLent(r); err == nil {
		t.Fatal("device number out of bounds accepted")
	}
}

// « Ne plus demander »: the dock kept is lent without question when plugged
// in again, and after a restart of osixia-atoll-agent; never against a refusal;
// forgotten, it is asked about again. Another dock is still asked about.
func TestLendRemembered(t *testing.T) {
	mode := policy.LendAsk
	m := lendManager(t, &mode)
	path, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer path.Close()
	m.LendMemory = NewLendMemory(path)
	kept := dock()
	kept.Serial, kept.Manufacturer, kept.Product = "AB12", "DisplayLink", "D6000\x00"
	m.set(true, []*usbvmv1.Device{kept})
	lendState(t, m, LendWaiting)
	if err := m.Lend(refOf(m, "4-1.1"), true); err != nil {
		t.Fatal(err)
	}
	lendState(t, m, LendLent)
	if got := NewLendMemory(path).List(); len(got) != 1 || got[0].Identity != "17e9:4307:AB12" || got[0].Name != "DisplayLink D6000" {
		t.Fatalf("kept %+v", got)
	}
	// Plugged in again, by a new osixia-atoll-agent: lent at once.
	m.set(true, nil)
	m.LendMemory = NewLendMemory(path)
	m.set(true, []*usbvmv1.Device{kept})
	lendState(t, m, LendLent)
	// Another dock of the same model is asked about.
	m.set(true, nil)
	other := dock()
	other.Serial = "CD34"
	m.set(true, []*usbvmv1.Device{other})
	lendState(t, m, LendWaiting)
	// Never, the memory does not lend.
	m.set(true, nil)
	mode = policy.LendNever
	m.set(true, []*usbvmv1.Device{kept})
	lendState(t, m, LendRefused)
	// Forgotten: asked about again.
	mode = policy.LendAsk
	if err := m.ForgetLend("17e9:4307:AB12"); err != nil {
		t.Fatal(err)
	}
	m.set(true, nil)
	m.set(true, []*usbvmv1.Device{kept})
	lendState(t, m, LendWaiting)
	if got := NewLendMemory(path).List(); len(got) != 0 {
		t.Fatalf("kept %+v after forgetting", got)
	}
}

func TestLendIdentity(t *testing.T) {
	for serial, want := range map[string]string{"AB12": "17e9:4307:AB12", "": "17e9:4307:", "a:b": "", "x\x01": "", string(make([]byte, 65)): ""} {
		d := dock()
		d.Serial = serial
		if got := lendIdentity(d); got != want {
			t.Errorf("identity of serial %q: %q, want %q", serial, got, want)
		}
	}
}

func TestLendPreference(t *testing.T) {
	files, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	m := NewLendMemory(files)
	p := policy.Policy{Lend: &policy.Setting[policy.Lend]{Value: policy.LendNever}}
	if m.Mode(p) != policy.LendNever {
		t.Fatal("default ignored")
	}
	if err := m.SetPreference(p, policy.LendAlways); err != nil {
		t.Fatal(err)
	}
	m = NewLendMemory(files)
	if m.Mode(p) != policy.LendAlways {
		t.Fatal("preference lost")
	}
	if m.SetPreference(p, "invalid") == nil {
		t.Fatal("accepted invalid preference")
	}
	p.Lend.Imposed = true
	if m.Mode(p) != policy.LendNever || m.SetPreference(p, policy.LendAsk) == nil {
		t.Fatal("local lock ignored")
	}
	p.Lend.Imposed = false
	for _, lock := range []policy.Lock{policy.LockPerson, policy.LockAll} {
		forced := policy.ResolvePolicy(p, &policy.MDMLayer[policy.Policy]{Document: p, Locks: map[string]policy.Lock{"lend": lock}})
		if m.Mode(forced) != policy.LendNever || m.SetPreference(forced, policy.LendAsk) == nil {
			t.Fatalf("ignored %s", lock)
		}
	}
	if m.Mode(p) != policy.LendAlways {
		t.Fatal("preference overwritten")
	}
	m.Reload(personaldir.Closed{})
	if m.Mode(p) != policy.LendNever || m.SetPreference(p, policy.LendAlways) == nil {
		t.Fatal("preference crossed spaces")
	}
}

// A revocation does not wait for the VM, enumeration or the network card.
// A delayed worker cannot attach after cancellation, even on a new attempt.
func TestRevokePreparingLend(t *testing.T) {
	for _, attached := range []bool{false, true} {
		name := "before attach"
		if attached {
			name = "after attach"
		}
		t.Run(name, func(t *testing.T) {
			mode := policy.LendAlways
			m := lendManager(t, &mode)
			ready := make(chan error, 1)
			released := make(chan struct{})
			done := make(chan error, 1)
			lendDevice = func(ctx context.Context, _ uint32, _ string, _ lentIdentity, _ LentNetwork, attach func(int, uintptr, uint32, uint32) error) ([]string, error) {
				var err error
				if attached {
					err = attach(3, 0, 1, 1)
				}
				ready <- err
				<-released
				if !attached {
					err = attach(3, 0, 1, 1)
				} else {
					err = ctx.Err()
				}
				done <- err
				return nil, err
			}
			m.set(true, []*usbvmv1.Device{dock()})
			if err := <-ready; err != nil {
				close(released)
				t.Fatal(err)
			}
			mode = policy.LendNever
			m.LendPolicyChanged()
			detached, err := os.ReadFile(filepath.Join(vhciRoot, "detach"))
			close(released)
			if got := <-done; !errors.Is(got, context.Canceled) {
				t.Fatalf("worker not cancelled: %v", got)
			}
			if err != nil || attached && string(detached) != "3" || !attached && len(detached) != 0 {
				t.Fatalf("detach at revocation: %q, %v", detached, err)
			}
			lendState(t, m, LendRefused)
		})
	}
}

func TestCancelLendWaitingForVM(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := attachLent(ctx, r, vhciAttach)
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting for VM despite cancellation")
	}
}

func TestDockReplacedWithoutEmptyInventory(t *testing.T) {
	mode := policy.LendAsk
	m := lendManager(t, &mode)
	files, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	m.LendMemory = NewLendMemory(files)
	first := dock()
	first.Serial = "one"
	m.set(true, []*usbvmv1.Device{first})
	if err := m.Lend(refOf(m, first.BusId), true); err != nil {
		t.Fatal(err)
	}
	lendState(t, m, LendLent)
	second := dock()
	second.Serial = "two"
	m.set(true, []*usbvmv1.Device{second})
	lendState(t, m, LendWaiting)
	if got := read(filepath.Join(vhciRoot, "detach")); got != "3" {
		t.Fatal("old dock not detached")
	}
	if err := m.Lend(refOf(m, second.BusId), true); err != nil {
		t.Fatal(err)
	}
	lendState(t, m, LendLent)
	if !m.LendMemory.Has(lendIdentity(second)) {
		t.Fatal("wrong dock remembered")
	}
	third := dock()
	third.Serial = second.Serial
	third.ProductId++
	m.set(true, []*usbvmv1.Device{third})
	lendState(t, m, LendWaiting)
}

func TestLendRefusalOriginChanges(t *testing.T) {
	mode := policy.LendNever
	m := lendManager(t, &mode)
	by := policy.SetByOrganization
	m.LendSetBy = func() string { return by }
	m.set(true, []*usbvmv1.Device{dock()})
	for _, origin := range []string{policy.SetByOrganization, policy.SetByAdministrator, ""} {
		by = origin
		m.LendPolicyChanged()
		got := m.Lendings()[dock().BusId]
		if got.State != LendRefused || origin != "" && got.Reason != "désactivé "+origin || origin == "" && got.Reason != "désactivé dans les réglages des stations d’accueil" {
			t.Fatal(got)
		}
	}
}

// The lending keeps the device the person or the policy decided on, its
// vendor, product and serial number, for the computer to check it against
// the device the VM attaches (lendable).
func TestLendKeepsTheDeviceDecidedOn(t *testing.T) {
	mode := policy.LendAlways
	m := lendManager(t, &mode)
	got := make(chan lentIdentity, 1)
	lendDevice = func(_ context.Context, _ uint32, _ string, want lentIdentity, _ LentNetwork, attach func(int, uintptr, uint32, uint32) error) ([]string, error) {
		got <- want
		return nil, attach(3, 0, 1, 1)
	}
	d := dock()
	d.Serial = "SN-0001"
	m.set(true, []*usbvmv1.Device{d})
	if want := (lentIdentity{0x17e9, 0x4307, "SN-0001", 0}); <-got != want {
		t.Fatalf("lending decided for another device than %v", want)
	}
	lendState(t, m, LendLent)
}
