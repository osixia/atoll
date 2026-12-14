package usbdev

import (
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"testing"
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
