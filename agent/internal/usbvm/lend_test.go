package usbvm

import (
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
	if err := os.WriteFile(filepath.Join(root, "detach"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	lendDevice = func(uint32, string, LentNetwork) (int, []string, error) { return 3, nil, nil }
	return &Manager{LendMode: func() policy.Lend { return *mode }}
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
	if err := m.Lend("4-1.1", false); err != nil {
		t.Fatal(err)
	}
	lendState(t, m, LendLent)
	// Lent, it serves no islet.
	if err := m.Attach("4-1.1", "debian"); err == nil {
		t.Fatal("a device lent given to an islet")
	}
	if err := m.Unlend("4-1.1"); err != nil {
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
	if err := m.Lend("4-1.1", false); err == nil {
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
	if err := m.Lend("4-1.1", true); err != nil {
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
