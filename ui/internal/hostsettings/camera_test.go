package hostsettings

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/ui/internal/settings"
)

type cameraPassthrough struct{ fakePassthrough }

func (p *cameraPassthrough) AttachUSB(env string, address settings.USBAddress) error {
	if p.holders[address] != "" {
		return errors.New("camera must leave its previous VM first")
	}
	return p.fakePassthrough.AttachUSB(env, address)
}

func TestCameraExclusiveAssignmentAndRevocation(t *testing.T) {
	root := t.TempDir()
	p := &cameraPassthrough{fakePassthrough{running: []string{"debian"}, holders: map[settings.USBAddress]string{}}}
	h := New()
	h.usbRoot, h.Passthrough = root, p
	h.refreshUSB(nil)
	// Like USB, a newly plugged camera goes to the only running VM.
	fakeUSB(t, root, "1-1", "046d", "0825", "Webcam", [3]string{"0e", "01", "00"}, [3]string{"01", "01", "00"})
	for file, value := range map[string]string{"busnum": "1", "devnum": "7"} {
		if err := os.WriteFile(filepath.Join(root, "1-1", file), []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.refreshUSB(nil)
	address := settings.USBAddress{Bus: 1, Device: 7}
	if p.holders[address] != "debian" || h.Snapshot().Devices[0].Attached != "debian" {
		t.Fatal("camera did not follow the USB automatic assignment")
	}
	if got := h.PeripheralLevel(h.Snapshot(), "debian", settings.BusUSB); got == settings.PeripheralPending {
		t.Fatal("camera advertised as pending USB")
	}
	if err := h.AttachDevice(usbID(h, "1-1"), "ubuntu"); err == nil {
		t.Fatal("camera given to a stopped VM")
	}
	// The dedicated camera permission is independent of generic USB.
	if err := h.Harden(settings.Hardening{Bus: func(string, string) bool { return false }}); err != nil {
		t.Fatal(err)
	}
	if err := h.DetachDevice(usbID(h, "1-1")); err != nil {
		t.Fatal(err)
	}
	if err := h.AttachDevice(usbID(h, "1-1"), "debian"); err != nil {
		t.Fatal(err)
	}
	p.running = []string{"debian", "ubuntu"}
	if err := h.AttachDevice(usbID(h, "1-1"), "ubuntu"); err != nil {
		t.Fatal(err)
	}
	if p.holders[address] != "ubuntu" || h.Snapshot().Devices[0].Attached != "ubuntu" {
		t.Fatal("camera transfer failed")
	}
	// With several running VMs, replugging returns to the last allowed one,
	// exactly like a USB stick.
	if err := os.RemoveAll(filepath.Join(root, "1-1")); err != nil {
		t.Fatal(err)
	}
	h.refreshUSB(nil)
	if len(p.holders) != 0 {
		t.Fatal("unplugged camera stayed in the VM")
	}
	fakeUSB(t, root, "1-1", "046d", "0825", "Webcam", [3]string{"0e", "01", "00"}, [3]string{"01", "01", "00"})
	for file, value := range map[string]string{"busnum": "1", "devnum": "7"} {
		if err := os.WriteFile(filepath.Join(root, "1-1", file), []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.refreshUSB(nil)
	if p.holders[address] != "ubuntu" || h.Snapshot().Devices[0].Attached != "ubuntu" {
		t.Fatal("camera did not remember its USB destination")
	}
	// Revoking the environment permission really removes the live USB device.
	if err := h.Harden(settings.Hardening{Environment: func(env string, d settings.Device) bool { return env != "ubuntu" || d.Kind != settings.KindCamera }}); err != nil {
		t.Fatal(err)
	}
	if len(p.holders) != 0 || h.Snapshot().Devices[0].Attached != "" {
		t.Fatal("camera stayed attached after revocation")
	}
	if err := h.AttachDevice(usbID(h, "1-1"), "ubuntu"); err == nil {
		t.Fatal("forbidden camera attached")
	}
	if err := h.AttachDevice(usbID(h, "1-1"), "debian"); err != nil {
		t.Fatal(err)
	}
	if err := h.Harden(settings.Hardening{Station: func(d settings.Device) string {
		if d.Kind == settings.KindCamera {
			return "caméra désactivée"
		}
		return ""
	}}); err != nil {
		t.Fatal(err)
	}
	if p.holders[address] != "debian" || h.Snapshot().Devices[0].Hardened {
		t.Fatal("obsolete global camera rule must not override per-environment permissions")
	}
	if err := h.Harden(settings.Hardening{Environment: func(_ string, d settings.Device) bool { return d.Kind != settings.KindCamera }}); err != nil {
		t.Fatal(err)
	}
	if len(p.holders) != 0 {
		t.Fatal("per-environment camera permission did not revoke live access")
	}
	// A holder left by an earlier session must also obey persisted rules.
	p.holders[address] = "debian"
	h.Reconcile()
	if len(p.holders) != 0 || h.Snapshot().Devices[0].Attached != "" {
		t.Fatal("reconciliation restored a forbidden camera")
	}
}
