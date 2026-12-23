package hostsettings

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/ui/internal/settings"
)

func TestWithVM(t *testing.T) {
	host := []item{
		{ID: "usb-1-2", Name: "Ultra", Kind: settings.KindStorage, Identity: "usb:0781:5581:AB12", Bus: settings.BusUSB},
		{ID: "usb-1-3", Name: "Webcam", Kind: settings.KindCamera, Identity: "usb:0bda:565c:", Bus: settings.BusUSB},
	}
	if got := withVM(host, USBVM{}); len(got) != len(host) {
		t.Fatalf("without the VM: got %d devices, want %d", len(got), len(host))
	}

	got := withVM(host, USBVM{Devices: []VMDevice{
		{BusID: "1-1", Vendor: 0x0781, Product: 0x5581, Name: "Clé_de_Lucie", Serial: "AB12",
			Interfaces: []USBInterface{{Class: 0x08, Subclass: 0x06, Protocol: 0x50}}},
		{BusID: "1-2", Vendor: 0x1d6b, Product: 0x0002, DeviceClass: 0x09},
		{BusID: "1-3", Vendor: 0x1d5c, Product: 0x7102, Interfaces: []USBInterface{{Class: 0x11}}},
		{BusID: "1-5", Vendor: 0x0eef, Product: 0x0001, Name: "Touch", Input: "accepted", Interfaces: []USBInterface{{Class: 0x03}}},
	}})
	ids := map[string]item{}
	for _, it := range got {
		ids[it.ID] = it
	}
	if _, ok := ids["usb-1-2"]; ok {
		t.Error("the copy the host still sees of a device given to the VM is kept")
	}
	if _, ok := ids["usb-1-3"]; !ok {
		t.Error("a device of the host only is dropped")
	}
	if _, ok := ids["usbvm-1-2"]; ok {
		t.Error("a hub of the VM is listed")
	}
	key, ok := ids["usbvm-1-1"]
	if !ok {
		t.Fatal("a device of the VM is missing")
	}
	if key.Name != "Stockage USB" || key.Announced != "Clé de Lucie" || key.Kind != settings.KindStorage || !key.Connected || key.Address != (settings.USBAddress{VM: "1-1"}) {
		t.Errorf("device of the VM: got %+v", key)
	}
	if other := ids["usbvm-1-3"]; other.Name != "Périphérique USB" || other.Announced != "" {
		t.Errorf("device without a name: got %+v", other)
	}
	if touch := ids["usbvm-1-5"]; touch.Kind != settings.KindMouse {
		t.Errorf("touch screen relayed by the VM: kind %q", touch.Kind)
	}
	if len(host) != 2 || host[0].ID != "usb-1-2" {
		t.Error("the devices of the host are modified")
	}
}

// While the VM starts again, the host leaves alone the copy of a device it
// reserves for it.
func TestWithVMReserved(t *testing.T) {
	host := []item{
		{ID: "usb-2-2", Identity: "usb:0781:5581:AB12", Bus: settings.BusUSB},
		{ID: "usb-1-3", Identity: "usb:0bda:565c:", Bus: settings.BusUSB},
	}
	got := withVM(host, USBVM{Reserved: []string{"0781:5581"}})
	if len(got) != 1 || got[0].ID != "usb-1-3" {
		t.Fatalf("got %+v", got)
	}
}

// The agent decides what a device is, by more than what its functions tell.
func TestWithVMNetworkAdapters(t *testing.T) {
	items := withVM(nil, USBVM{Devices: []VMDevice{
		{BusID: "1-1", Vendor: 0x0bda, Product: 0x8179, Name: "Clé", Interfaces: []USBInterface{{Class: 0xff}}, Network: true, WiFi: true},
		{BusID: "1-2", Vendor: 0x0bda, Product: 0x8153, Name: "LAN", Interfaces: []USBInterface{{Class: 0xff}}, Network: true},
		{BusID: "1-3", Vendor: 0x0781, Product: 0x5581, Name: "Clé USB", Interfaces: []USBInterface{{Class: 0x08}}},
	}})
	if len(items) != 3 {
		t.Fatal(items)
	}
	key, card, storage := items[0], items[1], items[2]
	if allowed, refusal := deviceSupport(key); key.Kind != settings.KindNetwork || len(allowed) != 0 || refusal != "clé Wi-Fi : non prise en charge" {
		t.Errorf("Wi-Fi key: %v %v %q", key, allowed, refusal)
	}
	if allowed, refusal := deviceSupport(card); card.Kind != settings.KindNetwork || len(allowed) != 0 || refusal != "carte réseau : elle se règle dans la page Réseau" {
		t.Errorf("network card: %v %v %q", card, allowed, refusal)
	}
	if storage.Kind != settings.KindStorage {
		t.Errorf("storage: %v", storage)
	}
}

// A security key is first a smartcard reader: its keyboard, waiting in the
// agent, is never asked about on the computer, and the key may go to an
// islet; a keyboard alone, or a headset with keys, keeps its question.
func TestKeyboardOfAnotherDeviceNotAsked(t *testing.T) {
	h := New()
	h.usb = withVM(nil, USBVM{Devices: []VMDevice{
		{BusID: "1-2", Vendor: 0x1050, Product: 0x0407, Name: "YubiKey", Input: "waiting", Code: "123456",
			Interfaces: []USBInterface{{Class: 0x03, Subclass: 1, Protocol: 1}, {Class: 0x0b}}},
		{BusID: "1-3", Vendor: 0x046d, Product: 0xc31c, Name: "Clavier", Input: "refused", Code: "654321",
			Interfaces: []USBInterface{{Class: 0x03, Subclass: 1, Protocol: 1}}},
		{BusID: "1-4", Vendor: 0x0d8c, Product: 0x0014, Name: "Casque", Input: "waiting", Code: "111111",
			Interfaces: []USBInterface{{Class: 0x01, Subclass: 1}, {Class: 0x01, Subclass: 2}, {Class: 0x03, Subclass: 0, Protocol: 1}}},
	}})
	s := h.Snapshot()
	if len(s.Devices) != 3 {
		t.Fatalf("devices: %+v", s.Devices)
	}
	key, keyboard, headset := s.Devices[0], s.Devices[1], s.Devices[2]
	if key.Kind != settings.KindSmartcard || key.Waiting || key.Declined || key.Code != "" || key.Refusal != "" || len(key.Allowed) == 0 || key.AsksKeyboard() {
		t.Fatalf("security key: %+v", key)
	}
	if keyboard.Kind != settings.KindKeyboard || !keyboard.Declined || keyboard.Code == "" || keyboard.Refusal == "" {
		t.Fatalf("keyboard: %+v", keyboard)
	}
	// A USB headset serves this computer: its keys keep their question.
	if headset.Kind != settings.KindAudio || !headset.Waiting || !headset.AsksKeyboard() {
		t.Fatalf("headset: %+v", headset)
	}
}

// The FIDO function a security key declares names it; its kind, which the
// rules follow, does not change, nor does the name of a stick that has it too.
func TestSecurityKeyName(t *testing.T) {
	got := withVM(nil, USBVM{Devices: []VMDevice{
		{BusID: "1-1", Name: "Clé bleue", SecurityKey: true, Interfaces: []USBInterface{{Class: 0x03}}},
		{BusID: "1-2", SecurityKey: true, Interfaces: []USBInterface{{Class: 0x03, Protocol: 1}, {Class: 0x03}, {Class: 0x0b}}},
		{BusID: "1-3", SecurityKey: true, Interfaces: []USBInterface{{Class: 0x03}, {Class: 0x08}}},
		{BusID: "1-4", Interfaces: []USBInterface{{Class: 0x03}}},
	}})
	want := []item{{Name: "Clé de sécurité", Announced: "Clé bleue", Kind: settings.KindOther, SecurityKey: true}, {Name: "Clé de sécurité", Kind: settings.KindSmartcard, SecurityKey: true},
		{Name: "Stockage USB", Kind: settings.KindStorage}, {Name: "Périphérique USB", Kind: settings.KindOther}}
	for i, w := range want {
		if g := got[i]; g.Name != w.Name || g.Announced != w.Announced || g.Kind != w.Kind || g.SecurityKey != w.SecurityKey {
			t.Errorf("%s: %+v, want %+v", g.ID, g, w)
		}
	}
}

// A key the computer drives is told by the descriptor of its FIDO function,
// and stays named so once an islet took it, until it is unplugged.
func TestSecurityKeyOfTheComputer(t *testing.T) {
	root := t.TempDir()
	plug := func(devnum string) {
		fakeUSB(t, root, "1-5", "1234", "5678", "Bleue", [3]string{"03", "00", "00"})
		for name, v := range map[string]string{"busnum": "1", "devnum": devnum} {
			if err := os.WriteFile(filepath.Join(root, "1-5", name), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	plug("7")
	function := filepath.Join(root, "1-5", "1-5:1.0", "0003:1234:5678.0001")
	if err := os.MkdirAll(function, 0o755); err != nil {
		t.Fatal(err)
	}
	fido := []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x81, 0x02, 0xc0}
	if err := os.WriteFile(filepath.Join(function, "report_descriptor"), fido, 0o644); err != nil {
		t.Fatal(err)
	}
	h := &Host{usbRoot: root}
	name := func() string {
		items, err := h.scanUSB()
		if err != nil || len(items) != 1 || items[0].Kind != settings.KindOther {
			t.Fatalf("%+v %v", items, err)
		}
		return items[0].Name
	}
	if got := name(); got != "Clé de sécurité" {
		t.Fatalf("plugged: %q", got)
	}
	if err := os.RemoveAll(function); err != nil {
		t.Fatal(err)
	}
	if got := name(); got != "Clé de sécurité" {
		t.Fatalf("in an islet: %q", got)
	}
	plug("8")
	if got := name(); got != "Périphérique USB" {
		t.Fatalf("another in its place: %q", got)
	}
}
