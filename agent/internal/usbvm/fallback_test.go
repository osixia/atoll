package usbvm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// fakeBus builds the sysfs tree of a controller: a dock hub with a keyboard
// and a key behind it, and a webcam.
func fakeBus(t *testing.T) (root string) {
	root = t.TempDir()
	bus := filepath.Join(root, "0000:00:14.0", "usb1")
	files := map[string]string{
		"interface_authorized_default":        "1",
		"1-0:1.0/bInterfaceClass":             "09",
		"1-0:1.0/authorized":                  "1",
		"1-1/authorized":                      "0",
		"1-1/1-1:1.0/bInterfaceClass":         "09",
		"1-1/1-1:1.0/authorized":              "0",
		"1-1/1-1.2/authorized":                "0",
		"1-1/1-1.2/1-1.2:1.0/bInterfaceClass": "03",
		"1-1/1-1.2/1-1.2:1.0/authorized":      "0",
		"1-1/1-1.3/authorized":                "0",
		"1-1/1-1.3/1-1.3:1.0/bInterfaceClass": "08",
		"1-1/1-1.3/1-1.3:1.0/authorized":      "0",
		"1-6/authorized":                      "0",
		"1-6/1-6:1.0/bInterfaceClass":         "0e",
		"1-6/1-6:1.0/authorized":              "0",
	}
	for name, content := range files {
		path := filepath.Join(bus, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Symlink("../../../bus/usb/drivers/hub", filepath.Join(bus, "1-1", "driver"))
	return root
}

func TestAuthorizeInput(t *testing.T) {
	pciDevices = fakeBus(t)
	_ = os.WriteFile(driversProbe, nil, 0644)
	authorizeInput(Controller{Domain: "0000", Bus: "00", Slot: "14", Function: "0"})
	if probed := read(driversProbe); probed != "1-1:1.0" && probed != "1-1.2:1.0" {
		t.Errorf("interfaces authorized not probed: %q", probed)
	}
	bus := filepath.Join(pciDevices, "0000:00:14.0", "usb1")
	for name, want := range map[string]string{
		"interface_authorized_default":   "0",
		"1-1/authorized":                 "1",
		"1-1/1-1:1.0/authorized":         "1",
		"1-1/1-1.2/authorized":           "1",
		"1-1/1-1.2/1-1.2:1.0/authorized": "1",
		"1-1/1-1.3/1-1.3:1.0/authorized": "0",
		"1-6/1-6:1.0/authorized":         "0",
	} {
		if got := read(filepath.Join(bus, name)); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// A VM that keeps failing gives its controllers back to the host, which no
// longer authorizes its USB devices by default.
func TestFallback(t *testing.T) {
	pciDevices = fakeBus(t)
	authorizedDefault = filepath.Join(t.TempDir(), "authorized_default")
	authorizeFor = 10 * time.Millisecond
	t.Cleanup(func() {
		authorizeFor = 15 * time.Second
	})
	_ = os.WriteFile(authorizedDefault, []byte("1"), 0644)
	destroyed := 0
	m := &Manager{Config: Config{Name: "usb", Controllers: []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}},
		Virsh: func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			switch args[0] {
			case "destroy":
				destroyed++
			case "list":
				if destroyed == 0 {
					return []byte("usb\n"), nil
				}
			case "dumpxml":
				return nil, errors.New("the VM stopped")
			}
			return nil, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	for start := time.Now(); !m.Fallback(); time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 3*failures*retry {
			t.Fatal("no fallback")
		}
	}
	if got := read(authorizedDefault); got != "0" {
		t.Errorf("authorized_default %s", got)
	}
	if got := read(filepath.Join(pciDevices, "0000:00:14.0", "usb1", "1-1", "1-1.2", "1-1.2:1.0", "authorized")); got != "1" {
		t.Errorf("keyboard not authorized: %s", got)
	}
	if !m.Agent().Fallback {
		t.Error("fallback not reported")
	}
	cancel()
	<-done
	if destroyed == 0 {
		t.Error("VM never destroyed")
	}
}

// The tests never touch the sysfs of the station.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "usbvm-test-")
	if err != nil {
		panic(err)
	}
	authorizedDefault = filepath.Join(dir, "authorized_default")
	pciDevices = filepath.Join(dir, "pci")
	driversProbe = filepath.Join(dir, "drivers_probe")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// Given back to the computer in an added session, every device is
// authorized again, the key and the webcam too, and by default.
func TestRelease(t *testing.T) {
	pciDevices = fakeBus(t)
	authorizedDefault = filepath.Join(t.TempDir(), "authorized_default")
	authorizeFor = 10 * time.Millisecond
	t.Cleanup(func() { authorizeFor = 15 * time.Second })
	_ = os.WriteFile(authorizedDefault, []byte("0"), 0644)
	m := &Manager{Config: Config{Controllers: []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}}}
	after, err := m.Release()
	if err != nil {
		t.Fatal(err)
	}
	if read(authorizedDefault) != "1" {
		t.Fatal("not authorized by default after release")
	}
	after(context.Background())
	bus := filepath.Join(pciDevices, "0000:00:14.0", "usb1")
	for _, name := range []string{"interface_authorized_default", "1-1/authorized", "1-1/1-1.2/1-1.2:1.0/authorized", "1-1/1-1.3/1-1.3:1.0/authorized", "1-6/authorized", "1-6/1-6:1.0/authorized"} {
		if got := read(filepath.Join(bus, name)); got != "1" {
			t.Errorf("%s: %s, want 1", name, got)
		}
	}
}

// The computer starts holding its USB after a USB VM left its devices
// unauthorized: all authorized again, by default too.
func TestAuthorizeComputer(t *testing.T) {
	dir := t.TempDir()
	authorizedDefault = filepath.Join(dir, "authorized_default")
	usbDevices = filepath.Join(dir, "devices")
	driversProbe = filepath.Join(dir, "drivers_probe")
	t.Cleanup(func() { usbDevices = "/sys/bus/usb/devices" })
	// Long enough for one more pass, after which a device comes.
	authorizeFor = 1200 * time.Millisecond
	t.Cleanup(func() { authorizeFor = 15 * time.Second })
	files := map[string]string{
		"usb1/interface_authorized_default": "0",
		"usb1/authorized":                   "1",
		"1-10/authorized":                   "0",
		"1-10:1.0/authorized":               "0",
		"1-10:1.1/authorized":               "1",
	}
	for name, value := range files {
		path := filepath.Join(usbDevices, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(value), 0o644)
	}
	_ = os.WriteFile(authorizedDefault, []byte("0"), 0o644)
	_ = os.WriteFile(driversProbe, nil, 0o644)
	AuthorizeComputer()
	if read(authorizedDefault) != "1" {
		t.Fatal("not authorized by default")
	}
	for name := range files {
		if got := read(filepath.Join(usbDevices, name)); got != "1" {
			t.Errorf("%s: %s, want 1", name, got)
		}
	}
	if read(driversProbe) != "1-10:1.0" {
		t.Errorf("interface not bound: %q", read(driversProbe))
	}
}

// A device the controller given back finds after the first passes, as the
// Bluetooth adapter of the development laptop, is authorized too.
func TestAuthorizeComputerLateDevice(t *testing.T) {
	dir := t.TempDir()
	authorizedDefault = filepath.Join(dir, "authorized_default")
	usbDevices = filepath.Join(dir, "devices")
	driversProbe = filepath.Join(dir, "drivers_probe")
	authorizeFor = 1200 * time.Millisecond
	t.Cleanup(func() { usbDevices = "/sys/bus/usb/devices"; authorizeFor = 15 * time.Second })
	_ = os.MkdirAll(usbDevices, 0o755)
	_ = os.WriteFile(authorizedDefault, []byte("0"), 0o644)
	AuthorizeComputer()
	late := filepath.Join(usbDevices, "3-10", "authorized")
	_ = os.MkdirAll(filepath.Dir(late), 0o755)
	_ = os.WriteFile(late, []byte("0"), 0o644)
	time.Sleep(authorizeFor + authorizeEvery)
	if read(late) != "1" {
		t.Fatal("late device left unauthorized")
	}
}

// While the USB is promised to its VM, the computer drives its keyboards,
// mice and hubs alone: a key or a network card waits for the VM.
func TestAuthorizeInputs(t *testing.T) {
	dir := t.TempDir()
	usbDevices = filepath.Join(dir, "devices")
	driversProbe = filepath.Join(dir, "drivers_probe")
	authorizeFor = 300 * time.Millisecond
	t.Cleanup(func() { usbDevices = "/sys/bus/usb/devices"; authorizeFor = 15 * time.Second })
	files := map[string]string{
		"usb1/interface_authorized_default": "1",
		"1-1/authorized":                    "0",
		"1-1:1.0/authorized":                "0",
		"1-1:1.0/bInterfaceClass":           "03",
		"1-2/authorized":                    "0",
		"1-2:1.0/authorized":                "0",
		"1-2:1.0/bInterfaceClass":           "08",
		"1-3:1.0/authorized":                "0",
		"1-3:1.0/bInterfaceClass":           "09",
	}
	for name, value := range files {
		path := filepath.Join(usbDevices, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(value), 0o644)
	}
	_ = os.WriteFile(driversProbe, nil, 0o644)
	// A device is authorized only once its bus authorizes no interface by
	// default, whatever the order of their names (1-1 before usb1).
	busDefault := filepath.Join(usbDevices, "usb1/interface_authorized_default")
	var mu sync.Mutex
	writeFile = func(path string, data []byte, perm os.FileMode) error {
		mu.Lock()
		defer mu.Unlock()
		if filepath.Base(path) == "authorized" && read(busDefault) != "0" {
			t.Errorf("%s authorized while its bus authorized interfaces by default", path)
		}
		return os.WriteFile(path, data, perm)
	}
	t.Cleanup(func() { writeFile = os.WriteFile })
	AuthorizeInputs()
	want := map[string]string{
		"usb1/interface_authorized_default": "0",
		"1-1/authorized":                    "1",
		"1-1:1.0/authorized":                "1",
		"1-2/authorized":                    "1",
		"1-2:1.0/authorized":                "0",
		"1-3:1.0/authorized":                "1",
	}
	for name, value := range want {
		if got := read(filepath.Join(usbDevices, name)); got != value {
			t.Errorf("%s: %s, want %s", name, got, value)
		}
	}
	time.Sleep(400 * time.Millisecond)
}

func TestInputRequiresConfirmedBusRestriction(t *testing.T) {
	oldPCI, oldWrite, oldProbe := pciDevices, writeFile, driversProbe
	t.Cleanup(func() { pciDevices, writeFile, driversProbe = oldPCI, oldWrite, oldProbe })
	driversProbe = filepath.Join(t.TempDir(), "probe")
	for _, failure := range []error{os.ErrPermission, nil} {
		pciDevices = fakeBus(t)
		root := filepath.Join(pciDevices, "0000:00:14.0")
		bus := filepath.Join(root, "usb1")
		writeFile = func(path string, data []byte, perm os.FileMode) error {
			if path == filepath.Join(bus, "interface_authorized_default") {
				return failure
			}
			return os.WriteFile(path, data, perm)
		}
		authorizeInput(Controller{Domain: "0000", Bus: "00", Slot: "14", Function: "0"})
		if read(filepath.Join(bus, "1-1/authorized")) != "0" {
			t.Fatal("unrestricted device in controller fallback")
		}
		for _, name := range []string{"1-1", "1-1/1-1:1.0"} {
			if err := os.Symlink(filepath.Join(bus, name), filepath.Join(root, filepath.Base(name))); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"usb2/interface_authorized_default", "2-1/authorized", "3-1/authorized"} {
			path := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("0"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		authorizeInputs(root, driversProbe)
		for _, name := range []string{"1-1", "1-1:1.0", "3-1"} {
			if read(filepath.Join(root, name, "authorized")) != "0" {
				t.Fatalf("allowed %s on unverified bus", name)
			}
		}
		if read(filepath.Join(root, "2-1/authorized")) != "1" {
			t.Fatal("healthy bus blocked")
		}
	}
}

// A dock may reveal its keyboard only after several scans. A newly plugged
// keyboard looks the same. Neither case extends the fallback window.
func TestFallbackKeyboardWindow(t *testing.T) {
	previous := pciDevices
	pciDevices = fakeBus(t)
	defer func() { pciDevices = previous }()
	bus := filepath.Join(pciDevices, "0000:00:14.0", "usb1")
	dock := filepath.Join(bus, "1-1")
	keyboard := filepath.Join(dock, "1-1.2")
	hidden := filepath.Join(pciDevices, "pending")
	if err := os.Rename(keyboard, hidden); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Config: Config{Name: "usb", Controllers: []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}},
		Virsh: func(context.Context, []byte, ...string) ([]byte, error) { return nil, nil }}
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- m.fallBack(t.Context()) }()
		synctest.Wait()
		if !m.Fallback() || read(filepath.Join(dock, "1-1:1.0", "authorized")) != "1" {
			t.Fatal("dock missing on first scan")
		}
		time.Sleep(14250 * time.Millisecond)
		if err := os.Rename(hidden, keyboard); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 15*time.Second {
			t.Fatalf("window lasted %v", elapsed)
		}
		if read(filepath.Join(keyboard, "1-1.2:1.0", "authorized")) != "1" {
			t.Fatal("keyboard missed during fallback")
		}
		if read(filepath.Join(dock, "1-1.3", "1-1.3:1.0", "authorized")) != "0" {
			t.Fatal("storage admitted")
		}
		late := filepath.Join(bus, "1-7", "1-7:1.0")
		if err := os.MkdirAll(late, 0755); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"bInterfaceClass": "03", "authorized": "0", "../authorized": "0"} {
			if err := os.WriteFile(filepath.Join(late, name), []byte(value), 0644); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second)
		if read(filepath.Join(late, "authorized")) != "0" {
			t.Fatal("keyboard admitted after fallback")
		}
	})
}
