package usbvm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFallbackRequiresConfirmedStop(t *testing.T) {
	active := true
	destroyed := false
	m := &Manager{Config: Config{Name: "usb"}, Virsh: func(ctx context.Context, _ []byte, args ...string) ([]byte, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("libvirt call has no deadline")
		}
		switch args[0] {
		case "list":
			if active {
				return []byte("usb\n"), nil
			}
			return nil, nil
		case "destroy":
			destroyed = true
			return nil, errors.New("destroy refused")
		default:
			t.Fatalf("unexpected virsh call: %v", args)
			return nil, nil
		}
	}}
	if err := m.fallBack(t.Context()); err == nil || !destroyed || m.Fallback() {
		t.Fatalf("fallback claimed while VM active: %v", err)
	}
	active = false
	if err := m.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestOldReleaseCannotAuthorizeAfterNewGuard(t *testing.T) {
	oldRoot, oldDef, oldProbe, oldFor := pciDevices, authorizedDefault, driversProbe, authorizeFor
	t.Cleanup(func() {
		pciDevices = oldRoot
		authorizedDefault = oldDef
		driversProbe = oldProbe
		authorizeFor = oldFor
	})
	pciDevices = fakeBus(t)
	dir := t.TempDir()
	authorizedDefault = filepath.Join(dir, "default")
	driversProbe = filepath.Join(dir, "probe")
	authorizeFor = time.Millisecond
	_ = os.WriteFile(authorizedDefault, []byte("0"), 0600)
	_ = os.WriteFile(driversProbe, nil, 0600)
	m := &Manager{Config: Config{Controllers: []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}}}
	late, err := m.Release()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.guard(); err != nil {
		t.Fatal(err)
	}
	late(context.Background())
	p := filepath.Join(pciDevices, "0000:00:14.0", "usb1", "1-6", "1-6:1.0", "authorized")
	if read(p) != "0" || read(authorizedDefault) != "0" {
		t.Fatal("stale recovery reopened USB")
	}
}
func TestUSBGuardFailurePreventsBoot(t *testing.T) {
	old := authorizedDefault
	oldVHCI := vhciRoot
	t.Cleanup(func() { authorizedDefault = old; vhciRoot = oldVHCI })
	vhciRoot = t.TempDir()
	authorizedDefault = t.TempDir()
	m := &Manager{Config: Config{Controllers: []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}}}
	if err := m.guard(); err == nil {
		t.Fatal("guard failure ignored")
	}
	creates := 0
	m.Virsh = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "create" {
			creates++
		}
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m.Run(ctx)
	if creates != 0 {
		t.Fatal("booted without USB guard")
	}
}
func TestThunderboltFailuresPreventCapture(t *testing.T) {
	for _, suffix := range []string{"driver_override", "remove", "unbind"} {
		t.Run(suffix, func(t *testing.T) {
			thunderboltSys(t, true)
			old := writeFile
			t.Cleanup(func() { writeFile = old })
			writeFile = func(path string, data []byte, mode os.FileMode) error {
				if strings.HasSuffix(path, suffix) {
					return errors.New("injected sysfs failure")
				}
				return os.WriteFile(path, data, mode)
			}
			controllers, _ := ParseControllers("0000:00:0d.2")
			m := &Manager{Config: Config{Controllers: controllers}}
			if err := m.holdPorts(); err == nil {
				t.Fatal("failed PCI barrier accepted")
			}
		})
	}
}
