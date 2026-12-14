package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

func TestCheckIOMMU(t *testing.T) {
	old := iommuGroups
	defer func() { iommuGroups = old }()
	iommuGroups = t.TempDir()
	var s *stopError
	if err := checkIOMMU(); !errors.As(err, &s) || s.Kind != installv1.StopKind_STOP_KIND_HARDWARE {
		t.Fatalf("no IOMMU group: %v", err)
	}
	iommuGroups = filepath.Join(t.TempDir(), "absent")
	if err := checkIOMMU(); !errors.As(err, &s) {
		t.Fatalf("no directory: %v", err)
	}
	iommuGroups = t.TempDir()
	os.Mkdir(filepath.Join(iommuGroups, "0"), 0o755)
	if err := checkIOMMU(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckMemory(t *testing.T) {
	old := memInfo
	defer func() { memInfo = old }()
	memInfo = filepath.Join(t.TempDir(), "meminfo")
	for _, c := range []struct {
		text string
		ok   bool
	}{
		{"MemTotal:       15662520 kB\nMemFree:         1000 kB\n", true},
		{"MemTotal:        6815744 kB\n", true}, // 6.5 GiB seen: 8 GiB installed
		{"MemTotal:        3923000 kB\n", false},
	} {
		if err := os.WriteFile(memInfo, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		err := checkMemory()
		var s *stopError
		if c.ok != (err == nil) || !c.ok && (!errors.As(err, &s) || s.Kind != installv1.StopKind_STOP_KIND_HARDWARE || !strings.Contains(s.Text, "8 Go")) {
			t.Fatalf("%q: %v", c.text, err)
		}
	}
	for _, bad := range []string{"", "MemTotal: x kB\n", "MemTotal: -5 kB\n"} {
		if err := os.WriteFile(memInfo, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		var s *stopError
		if err := checkMemory(); err == nil || errors.As(err, &s) {
			t.Fatalf("%q: read as %v", bad, err)
		}
	}
}

func TestCheckVirtualization(t *testing.T) {
	old := kvmDevice
	defer func() { kvmDevice = old }()
	kvmDevice = filepath.Join(t.TempDir(), "kvm")
	var s *stopError
	if err := checkVirtualization(); !errors.As(err, &s) || s.Kind != installv1.StopKind_STOP_KIND_HARDWARE || !strings.Contains(s.Text, "VT-x") {
		t.Fatalf("no virtualization: %v", err)
	}
	if err := os.WriteFile(kvmDevice, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkVirtualization(); err != nil {
		t.Fatal(err)
	}
}

// fakeSys is a kernel's view of the devices, as devhardware reads it.
type fakeSys struct{ root string }

func newFakeSys(t *testing.T) fakeSys {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"bus/pci/devices", "bus/usb/devices", "kernel/iommu_groups", "dev/block", "class/block"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(root, "mountinfo"), "1 0 0:1 / / rw - tmpfs tmpfs rw\n")
	write(t, filepath.Join(root, "swaps"), "Filename Type Size Used Priority\n")
	oldSys, oldMounts, oldSwaps := sysRoot, mountInfo, swapList
	sysRoot, mountInfo, swapList = root, filepath.Join(root, "mountinfo"), filepath.Join(root, "swaps")
	t.Cleanup(func() { sysRoot, mountInfo, swapList = oldSys, oldMounts, oldSwaps })
	return fakeSys{root}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// pci adds a device of class in the IOMMU group.
func (f fakeSys) pci(t *testing.T, id, class, group string) {
	t.Helper()
	real := filepath.Join(f.root, "devices", id)
	write(t, filepath.Join(real, "class"), class)
	symlink(t, real, filepath.Join(f.root, "bus/pci/devices", id))
	dir := filepath.Join(f.root, "kernel/iommu_groups", group)
	symlink(t, real, filepath.Join(dir, "devices", id))
	symlink(t, dir, filepath.Join(real, "iommu_group"))
}

func TestCheckSystemVMs(t *testing.T) {
	const wifi, usb, gpu = "0x028000", "0x0c0330", "0x030000"
	stopsFor := func(t *testing.T, what string) {
		t.Helper()
		var s *stopError
		if err := checkSystemVMs(); !errors.As(err, &s) || s.Kind != installv1.StopKind_STOP_KIND_HARDWARE || !strings.Contains(s.Title, what) {
			t.Fatalf("not stopped for %s: %v", what, err)
		}
	}
	t.Run("nothing to give", func(t *testing.T) {
		newFakeSys(t)
		if err := checkSystemVMs(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("each alone in its group", func(t *testing.T) {
		f := newFakeSys(t)
		f.pci(t, "0000:00:14.0", usb, "1")
		f.pci(t, "0000:01:00.0", wifi, "2")
		if err := checkSystemVMs(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("network card with the display", func(t *testing.T) {
		f := newFakeSys(t)
		f.pci(t, "0000:00:14.0", usb, "1")
		f.pci(t, "0000:01:00.0", wifi, "2")
		f.pci(t, "0000:01:00.1", gpu, "2")
		stopsFor(t, "réseau")
	})
	t.Run("USB controller with the display", func(t *testing.T) {
		f := newFakeSys(t)
		f.pci(t, "0000:00:14.0", usb, "1")
		f.pci(t, "0000:00:02.0", gpu, "1")
		f.pci(t, "0000:01:00.0", wifi, "2")
		stopsFor(t, "USB")
	})
	t.Run("one USB controller of two can go", func(t *testing.T) {
		f := newFakeSys(t)
		f.pci(t, "0000:00:14.0", usb, "1")
		f.pci(t, "0000:00:02.0", gpu, "1")
		f.pci(t, "0000:05:00.0", usb, "3")
		if err := checkSystemVMs(); err != nil {
			t.Fatal(err)
		}
	})
}
