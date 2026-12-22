package usbvm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func keptTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	oldDevices, oldProbe := usbDevices, driversProbe
	usbDevices, driversProbe = filepath.Join(dir, "devices"), filepath.Join(dir, "drivers_probe")
	t.Cleanup(func() { usbDevices, driversProbe = oldDevices, oldProbe })
	for name, value := range files {
		put(t, name, value)
	}
	if err := os.WriteFile(driversProbe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, name, value string) {
	t.Helper()
	path := filepath.Join(usbDevices, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
}

func keptDefault(t *testing.T, value string) string {
	t.Helper()
	old := authorizedDefault
	authorizedDefault = filepath.Join(t.TempDir(), "authorized_default")
	t.Cleanup(func() { authorizedDefault = old })
	if err := os.WriteFile(authorizedDefault, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
	return authorizedDefault
}

// Before the USB host drivers load, the kernel is told to authorize no
// device by default, or the drivers do not load.
func TestDenyByDefault(t *testing.T) {
	oldLoad, oldWrite := loadUSBCore, writeFile
	t.Cleanup(func() { loadUSBCore, writeFile = oldLoad, oldWrite })
	loadUSBCore = func(context.Context) error { return nil }
	path := keptDefault(t, "-1")
	if err := DenyByDefault(context.Background()); err != nil || read(path) != "0" {
		t.Fatalf("%v, %s", err, read(path))
	}
	// A write the kernel does not keep refuses.
	keptDefault(t, "1")
	writeFile = func(string, []byte, os.FileMode) error { return nil }
	if err := DenyByDefault(context.Background()); err == nil {
		t.Fatal("drivers allowed with devices authorized by default")
	}
}

// Behind a controller the computer keeps, a key plugged in before the
// start, the storage of a composite keyboard and a headset stay
// unauthorized; keyboards, mice and hubs work, those behind a hub too.
func TestAuthorizeKeptInputs(t *testing.T) {
	keptTree(t, map[string]string{
		"usb1/interface_authorized_default": "1",
		"1-1/authorized":                    "0",
		"1-1:1.0/authorized":                "0",
		"1-1:1.0/bInterfaceClass":           "09",
		"1-2/authorized":                    "0",
		"1-2:1.0/authorized":                "0",
		"1-2:1.0/bInterfaceClass":           "08",
		"1-3/authorized":                    "0",
		"1-3:1.0/authorized":                "0",
		"1-3:1.0/bInterfaceClass":           "03",
		"1-3:1.1/authorized":                "0",
		"1-3:1.1/bInterfaceClass":           "08",
		"1-4/authorized":                    "0",
		"1-4:1.0/authorized":                "0",
		"1-4:1.0/bInterfaceClass":           "01",
		"1-4:1.3/authorized":                "0",
		"1-4:1.3/bInterfaceClass":           "03",
	})
	oldSettle, oldQuiet := settleUdev, keptQuiet
	t.Cleanup(func() { settleUdev, keptQuiet = oldSettle, oldQuiet })
	keptQuiet = 1
	// The hub shows its keyboard once its interface is bound, the keyboard
	// its interface once authorized.
	settleUdev = func(context.Context) {
		if read(filepath.Join(usbDevices, "1-1:1.0/authorized")) == "1" && read(filepath.Join(usbDevices, "1-1.1/authorized")) == "" {
			put(t, "1-1.1/authorized", "0")
		}
		if read(filepath.Join(usbDevices, "1-1.1/authorized")) == "1" && read(filepath.Join(usbDevices, "1-1.1:1.0/authorized")) == "" {
			put(t, "1-1.1:1.0/authorized", "0")
			put(t, "1-1.1:1.0/bInterfaceClass", "03")
		}
	}
	AuthorizeKeptInputs(context.Background())
	want := map[string]string{
		"usb1/interface_authorized_default": "0",
		"1-1:1.0/authorized":                "1",
		"1-1.1:1.0/authorized":              "1",
		"1-2:1.0/authorized":                "0",
		"1-3:1.0/authorized":                "1",
		"1-3:1.1/authorized":                "0",
		"1-4:1.0/authorized":                "0",
		"1-4:1.3/authorized":                "1",
	}
	for name, value := range want {
		if got := read(filepath.Join(usbDevices, name)); got != value {
			t.Errorf("%s: %s, want %s", name, got, value)
		}
	}
}

// The agent authorizes the keyboards behind the controllers kept only where
// the kernel authorizes no device by default: elsewhere, it leaves them.
func TestKeepInputsOnly(t *testing.T) {
	files := map[string]string{
		"usb1/interface_authorized_default": "1",
		"1-1/authorized":                    "0",
		"1-1:1.0/authorized":                "0",
		"1-1:1.0/bInterfaceClass":           "03",
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	keptTree(t, files)
	keptDefault(t, "-1")
	KeepInputsOnly(ctx)
	if read(filepath.Join(usbDevices, "usb1/interface_authorized_default")) != "1" || read(filepath.Join(usbDevices, "1-1/authorized")) != "0" {
		t.Fatal("USB of a computer that authorizes by default changed")
	}
	keptTree(t, files)
	keptDefault(t, "0")
	KeepInputsOnly(ctx)
	if read(filepath.Join(usbDevices, "usb1/interface_authorized_default")) != "0" || read(filepath.Join(usbDevices, "1-1:1.0/authorized")) != "1" {
		t.Fatal("keyboard left unauthorized")
	}
}
