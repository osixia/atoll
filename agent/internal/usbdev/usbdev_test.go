package usbdev

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	kinds "github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/devices/devicestest"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScan(t *testing.T) {
	sys := t.TempDir()
	dir := filepath.Join(sys, "bus", "usb", "devices")
	write(t, filepath.Join(dir, "usb1", "idVendor"), "1d6b")
	for attr, v := range map[string]string{"idVendor": "0781", "idProduct": "5567", "manufacturer": "SanDisk", "product": "Cruzer Blade", "serial": "4C53", "bDeviceClass": "00", "speed": "480"} {
		write(t, filepath.Join(dir, "1-2", attr), v)
	}
	write(t, filepath.Join(dir, "1-2:1.0", "bInterfaceClass"), "08")
	for attr, v := range map[string]string{"idVendor": "413c", "idProduct": "301d", "bDeviceClass": "00", "speed": "1.5"} {
		write(t, filepath.Join(dir, "1-1", attr), v)
	}
	write(t, filepath.Join(dir, "1-1:1.1", "bInterfaceClass"), "03")
	write(t, filepath.Join(dir, "1-1:1.1", "bInterfaceProtocol"), "02")
	write(t, filepath.Join(dir, "1-1:1.0", "bInterfaceClass"), "03")
	write(t, filepath.Join(dir, "1-1:1.0", "bInterfaceSubClass"), "01")
	write(t, filepath.Join(dir, "1-1:1.0", "bInterfaceProtocol"), "01")
	// A headset: its sound card plays and records.
	write(t, filepath.Join(dir, "1-3", "idVendor"), "046d")
	write(t, filepath.Join(dir, "1-3:1.0", "bInterfaceClass"), "01")
	write(t, filepath.Join(dir, "1-3:1.0", "sound", "card0", "pcmC0D0p", "dev"), "116:3")
	write(t, filepath.Join(dir, "1-3:1.0", "sound", "card0", "pcmC0D0c", "dev"), "116:4")
	for id, configurations := range map[string][][]kinds.Interface{
		"1-1": {{{Class: 3, Subclass: 1, Protocol: 1}, {Class: 3, Protocol: 2}}},
		"1-2": {{{Class: 8}}},
		"1-3": {{{Class: 1}}},
	} {
		if err := os.WriteFile(filepath.Join(dir, id, "descriptors"), devicestest.Descriptors(configurations...), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	devices, err := Scan(sys)
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 3 || devices[0].BusId != "1-1" || devices[1].BusId != "1-2" || devices[2].BusId != "1-3" {
		t.Fatalf("devices %v", devices)
	}
	keyboard, key := devices[0], devices[1]
	if keyboard.VendorId != 0x413c || keyboard.SpeedKbps != 1500 || len(keyboard.Interfaces) != 2 || keyboard.Interfaces[0].Class != 3 || keyboard.Interfaces[0].Protocol != 1 || keyboard.Interfaces[1].Protocol != 2 || keyboard.Serial != "" {
		t.Fatalf("keyboard %v", keyboard)
	}
	if key.ProductId != 0x5567 || key.Manufacturer != "SanDisk" || key.Product != "Cruzer Blade" || key.Serial != "4C53" || key.SpeedKbps != 480000 || len(key.Interfaces) != 1 || key.Interfaces[0].Class != 8 {
		t.Fatalf("key %v", key)
	}
	if headset := devices[2]; !headset.Playback || !headset.Capture || key.Playback || key.Capture {
		t.Fatalf("sound cards: headset %v, key %v", headset, key)
	}
}

// A key whose second configuration is a modem, which the islet it would go to
// could choose, is told with both; one whose descriptors cannot be read, as
// having a function nothing establishes.
func TestScanEveryConfiguration(t *testing.T) {
	sys := t.TempDir()
	dir := filepath.Join(sys, "bus", "usb", "devices")
	for _, id := range []string{"1-1", "1-2"} {
		write(t, filepath.Join(dir, id, "idVendor"), "0781")
		write(t, filepath.Join(dir, id+":1.0", "bInterfaceClass"), "08")
	}
	raw := devicestest.Descriptors([]kinds.Interface{{Class: 8, Subclass: 6, Protocol: 0x50}}, []kinds.Interface{{Class: 2, Subclass: 2, Protocol: 1}})
	if err := os.WriteFile(filepath.Join(dir, "1-1", "descriptors"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	devices, err := Scan(sys)
	if err != nil || len(devices) != 2 {
		t.Fatalf("%v, %v", devices, err)
	}
	for n, want := range []string{kinds.KindNetwork, kinds.KindUnknown} {
		var functions []kinds.Interface
		for _, i := range devices[n].Interfaces {
			functions = append(functions, kinds.Interface{Class: int(i.Class), Subclass: int(i.Subclass), Protocol: int(i.Protocol)})
		}
		if kind, _ := kinds.USBKind(0, functions); kind != want {
			t.Errorf("%s: %s, want %s", devices[n].BusId, kind, want)
		}
	}
}

// A device declaring control characters, invalid UTF-8 or a long name is
// listed with a clean name, rather than having the inventory rejected.
func TestText(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "1-3", "product"), "Headset\x07 USB\xff\x01 "+strings.Repeat("é", 200))
	got := text(dir, "1-3", "product")
	if !strings.HasPrefix(got, "Headset USB ") || len(got) > maxText || !utf8.ValidString(got) || strings.ContainsAny(got, "\x07\x01") {
		t.Fatalf("got %q (%d bytes)", got, len(got))
	}
}
