package hostsettings

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/devices/devicestest"
	"github.com/osixia/atoll/ui/internal/settings"
)

// fakeUSB writes a device directory as the kernel shows it.
func fakeUSB(t *testing.T, root, name, vendor, product, label string, interfaces ...[3]string) {
	t.Helper()
	dir := filepath.Join(root, name)
	write := func(dir, file, content string) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(dir, "busnum", "1")
	write(dir, "devnum", "100")
	write(dir, "idVendor", vendor)
	write(dir, "idProduct", product)
	write(dir, "bDeviceClass", "00")
	if label != "" {
		write(dir, "product", label)
	}
	var functions []devices.Interface
	for i, c := range interfaces {
		sub := filepath.Join(dir, name+":1."+string(rune('0'+i)))
		write(sub, "bInterfaceClass", c[0])
		write(sub, "bInterfaceSubClass", c[1])
		write(sub, "bInterfaceProtocol", c[2])
		functions = append(functions, devices.Interface{Class: hexFile(sub, "bInterfaceClass"), Subclass: hexFile(sub, "bInterfaceSubClass"), Protocol: hexFile(sub, "bInterfaceProtocol")})
	}
	if err := os.WriteFile(filepath.Join(dir, "descriptors"), devicestest.Descriptors(functions), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A key that hides a network function in a configuration the kernel does not
// serve is shown as osixia-atoll-agent refuses it, not as a key.
func TestScanUSBOtherConfiguration(t *testing.T) {
	root := t.TempDir()
	fakeUSB(t, root, "1-1", "0781", "5583", "Key", [3]string{"08", "06", "50"})
	hidden := devicestest.Descriptors([]devices.Interface{{Class: 0x08, Subclass: 0x06, Protocol: 0x50}}, []devices.Interface{{Class: 0x02, Subclass: 0x02}})
	if err := os.WriteFile(filepath.Join(root, "1-1", "descriptors"), hidden, 0o644); err != nil {
		t.Fatal(err)
	}
	if items, err := scanUSB(root); err != nil || len(items) != 1 || items[0].Kind != settings.KindNetwork {
		t.Fatalf("items %+v, %v", items, err)
	}
}

func TestScanUSB(t *testing.T) {
	root := t.TempDir()
	fakeUSB(t, root, "1-1", "0781", "5583", "Ultra Fit", [3]string{"08", "06", "50"})
	fakeUSB(t, root, "1-2", "046d", "c31c", "USB Keyboard", [3]string{"03", "01", "01"}, [3]string{"03", "00", "00"})
	fakeUSB(t, root, "1-3", "0bda", "565c", "Integrated_Webcam_HD", [3]string{"0e", "01", "00"}, [3]string{"0e", "02", "00"})
	fakeUSB(t, root, "1-4", "0bda", "8153", "", [3]string{"ff", "ff", "00"}, [3]string{"02", "06", "00"}, [3]string{"0a", "00", "00"})
	fakeUSB(t, root, "1-5", "1050", "0407", "YubiKey", [3]string{"03", "00", "00"})
	fakeUSB(t, root, "1-6", "8087", "0026", "", [3]string{"e0", "01", "01"}, [3]string{"e0", "01", "01"})
	fakeUSB(t, root, "1-7", "0bda", "b812", "WLAN Adapter", [3]string{"ff", "ff", "ff"})
	fakeUSB(t, root, "1-8", "05e3", "0610", "Hub", [3]string{"09", "00", "00"})
	fakeUSB(t, root, "1-6:1.0", "x", "x", "")
	items, err := scanUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"usb-1-1": settings.KindStorage, "usb-1-2": settings.KindKeyboard, "usb-1-3": settings.KindCamera,
		"usb-1-4": settings.KindNetwork, "usb-1-5": settings.KindOther, "usb-1-6": settings.KindAdapter, "usb-1-7": settings.KindUnknown}
	if len(items) != len(want) {
		t.Fatalf("items %+v, want %d devices without the hub", items, len(want))
	}
	for _, it := range items {
		at, mark := agentipc.CutUSBRef(it.ID)
		if want[at] != it.Kind || mark == "" {
			t.Errorf("%s: kind %s, want %s", it.ID, it.Kind, want[at])
		}
	}
	if items[2].Name != "Caméra" || items[2].Announced != "Integrated Webcam HD" || items[1].Announced != "USB Keyboard" || items[3].Announced != "" || items[3].Name != "Carte réseau" || items[5].Name != "Adaptateur Bluetooth" {
		t.Errorf("names %q, %q, %q", items[2].Name, items[3].Name, items[5].Name)
	}
}

func TestLocalPermissionsDoNotRemoveDeviceSafetyBlocks(t *testing.T) {
	h := New()
	if err := h.Harden(settings.Hardening{
		Station: func(settings.Device) string { return "" },
		Bus:     func(string, string) bool { return true },
		Environment: func(_ string, d settings.Device) bool {
			return devices.ToIslet(devices.Places{}, devices.Places{}, d.Kind, d.Bus, d.Identity, false) == ""
		},
	}); err != nil {
		t.Fatal(err)
	}
	h.usb = []item{
		{ID: "network", Bus: settings.BusUSB, Kind: settings.KindNetwork, Paired: true, Connected: true},
		{ID: "unknown", Bus: settings.BusUSB, Kind: settings.KindUnknown, Paired: true, Connected: true},
		{ID: "storage", Bus: settings.BusUSB, Kind: settings.KindStorage, Paired: true, Connected: true},
	}
	// Phones and computers in Bluetooth are admitted, kept by the computer:
	// the rules may turn them off, nothing else blocks them (16 novembre 2026).
	h.bt.items = []item{
		{ID: "phone", Bus: settings.BusBluetooth, Kind: settings.KindPhone},
		{ID: "computer", Bus: settings.BusBluetooth, Kind: settings.KindComputer},
	}
	for _, d := range h.Snapshot().Devices {
		if d.ID == "phone" || d.ID == "computer" {
			if d.Refusal != "" || len(d.Allowed) != 0 {
				t.Fatalf("%s blocked or offered to islets: %+v", d.ID, d)
			}
			continue
		}
		if d.ID == "storage" {
			if d.Refusal != "" || len(d.Allowed) == 0 {
				t.Fatal("a supported device was blocked despite local permission")
			}
			continue
		}
		if d.Refusal == "" || len(d.Allowed) != 0 || d.Hardened {
			t.Fatalf("safety block lifted or mistaken for a local rule: %+v", d)
		}
		err := h.AttachDevice(d.ID, "debian")
		if err == nil || !strings.Contains(err.Error(), d.Refusal) || strings.Contains(err.Error(), "organisation") {
			t.Fatalf("blocked attachment lacks its real reason: %v", err)
		}
	}
}

func TestAttribution(t *testing.T) {
	root := t.TempDir()
	h := New()
	h.usbRoot = root
	fakeUSB(t, root, "1-1", "0781", "5583", "Ultra Fit", [3]string{"08", "06", "50"})
	fakeUSB(t, root, "1-4", "0bda", "8153", "", [3]string{"02", "06", "00"})
	h.refreshUSB(nil)
	snap := h.Snapshot()
	if snap.Devices[0].Attached != "" || snap.Devices[1].Refusal == "" {
		t.Fatalf("devices %+v: the new stick waits with two environments running, the network adapter is refused", snap.Devices)
	}
	if err := h.AttachDevice(usbID(h, "1-1"), "ubuntu"); err != nil {
		t.Fatal(err)
	}
	if err := h.AttachDevice(usbID(h, "1-4"), "debian"); err == nil {
		t.Fatal("refused device attached")
	}
	// An islet is named by its identifier: its name, or an unknown one, is
	// refused.
	for _, env := range []string{"Debian", "islet-404"} {
		if err := h.AttachDevice(usbID(h, "1-1"), env); err == nil {
			t.Fatalf("device attached to %q", env)
		}
	}
	// Unplugged then plugged again: back in the environment of last use.
	if err := os.RemoveAll(filepath.Join(root, "1-1")); err != nil {
		t.Fatal(err)
	}
	h.refreshUSB(nil)
	fakeUSB(t, root, "1-1", "0781", "5583", "Ultra Fit", [3]string{"08", "06", "50"})
	h.refreshUSB(nil)
	if got := h.Snapshot().Devices[0]; got.Attached != "ubuntu" || got.Last != "ubuntu" {
		t.Fatalf("replugged stick %+v, want back in Ubuntu", got)
	}
	// The islet leaves: its devices no longer go back there.
	h.ForgetIslet("ubuntu")
	if got := h.Snapshot().Devices[0]; got.Last != "" {
		t.Fatalf("stick %+v still remembers a removed islet", got)
	}
	if err := h.DetachDevice(usbID(h, "1-1")); err != nil {
		t.Fatal(err)
	}
	// Taken from its environment by the person, it stays on the computer
	// without question.
	if got := h.PeripheralLevel(h.Snapshot(), "ubuntu", settings.BusUSB); got != settings.PeripheralReady {
		t.Fatalf("detached stick: level %v, want ready", got)
	}
	if got := h.Snapshot().Devices[0]; got.Last != "" || !got.Ignored || got.Pending() {
		t.Fatalf("detached stick %+v, want ignored, remembering nothing", got)
	}
	// Plugged in again, it is asked about again; ignored, it is not.
	if err := os.RemoveAll(filepath.Join(root, "1-1")); err != nil {
		t.Fatal(err)
	}
	h.refreshUSB(nil)
	fakeUSB(t, root, "1-1", "0781", "5583", "Ultra Fit", [3]string{"08", "06", "50"})
	h.refreshUSB(nil)
	if got := h.Snapshot().Devices[0]; got.Ignored || !got.Pending() {
		t.Fatalf("replugged stick %+v, want waiting", got)
	}
	if err := h.IgnoreDevice(usbID(h, "1-1")); err != nil {
		t.Fatal(err)
	}
	if got := h.PeripheralLevel(h.Snapshot(), "ubuntu", settings.BusUSB); got != settings.PeripheralReady {
		t.Fatalf("ignored stick: level %v, want ready", got)
	}
	// Without an adapter, no Bluetooth icon.
	if got := h.PeripheralLevel(h.Snapshot(), "debian", settings.BusBluetooth); got != settings.PeripheralNone {
		t.Fatalf("Bluetooth level without adapter %v, want none", got)
	}
}

func TestSecurity(t *testing.T) {
	for _, c := range []struct {
		flags, wpa, rsn uint32
		want            string
	}{
		{0, 0, 0, ""},
		{apPrivacy, 0, 0, "WEP"},
		{apPrivacy, keyPSK, 0, "WPA"},
		{apPrivacy, 0, keyPSK, "WPA2"},
		{apPrivacy, 0, keyPSK | keySAE, "WPA2 WPA3"},
		{apPrivacy, 0, keySAE, "WPA3"},
		{apPrivacy, 0, key8021X, "Entreprise"},
		{apPrivacy, 0, keyOWE, ""},
	} {
		if got := security(c.flags, c.wpa, c.rsn); got != c.want {
			t.Errorf("security(%x, %x, %x) = %q, want %q", c.flags, c.wpa, c.rsn, got, c.want)
		}
	}
}

func TestEthernetStatus(t *testing.T) {
	for _, c := range []struct {
		d    nmDeviceInfo
		want string
	}{
		{nmDeviceInfo{iface: "eno2", state: deviceUnavailable, autoconn: true}, "Câble débranché"},
		{nmDeviceInfo{iface: "eno2", state: deviceActivated, carrier: true, connection: "Bureau"}, "Connecté"},
		{nmDeviceInfo{iface: "eno2", state: deviceDisconnected, carrier: true}, "Désactivé"},
	} {
		if got := ethernet(c.d); got.Status != c.want {
			t.Errorf("%+v: status %q, want %q", c.d, got.Status, c.want)
		}
	}
}

func TestNetworkOrderIsSteady(t *testing.T) {
	h := New()
	show := func(signals map[string]int) string {
		h.net.Networks = nil
		for _, name := range []string{"Café", "bureau", "Maison", "Voisin"} {
			h.net.Networks = append(h.net.Networks, settings.Network{ID: name, Name: name, Signal: signals[name]})
		}
		h.steady()
		var names []string
		for _, n := range h.net.Networks {
			names = append(names, n.Name)
		}
		return strings.Join(names, ",")
	}
	if got := show(map[string]int{"Café": 98, "bureau": 76, "Maison": 100, "Voisin": 30}); got != "bureau,Café,Maison,Voisin" {
		t.Fatalf("strong networks by name: %s", got)
	}
	// Small variations, even across the 75 limit, keep the order.
	if got := show(map[string]int{"Café": 100, "bureau": 72, "Maison": 97, "Voisin": 27}); got != "bureau,Café,Maison,Voisin" {
		t.Fatalf("after small variations: %s", got)
	}
	// A real change moves the network to its new group.
	if got := show(map[string]int{"Café": 100, "bureau": 60, "Maison": 97, "Voisin": 80}); got != "Café,Maison,Voisin,bureau" {
		t.Fatalf("after real changes: %s", got)
	}
}

// The secret agent marks a refused Wi-Fi password and leaves the secrets of
// other agents to them.
func TestSecretAgent(t *testing.T) {
	h := New()
	a := &agent{host: h}
	wifi := func(flags uint32) map[string]map[string]dbus.Variant {
		return map[string]map[string]dbus.Variant{
			"802-11-wireless": {"ssid": dbus.MakeVariant([]byte("S24"))},
			settingPSK:        {"key-mgmt": dbus.MakeVariant("wpa-psk"), "psk-flags": dbus.MakeVariant(flags)},
		}
	}
	id := networkID([]byte("S24"))
	if _, err := a.GetSecrets(wifi(agentOwned), "/c", settingPSK, nil, 0); err == nil || err.Name != noSecrets || h.refused[id] {
		t.Fatalf("keyring secret: %v, refused %v", err, h.refused[id])
	}
	if _, err := a.GetSecrets(wifi(0), "/c", settingPSK, nil, requestNew); err == nil || err.Name != userCanceled || !h.refused[id] {
		t.Fatalf("refused password: %v, refused %v", err, h.refused[id])
	}
	if _, err := a.GetSecrets(map[string]map[string]dbus.Variant{"vpn": {}}, "/c", "vpn", nil, requestNew); err == nil || err.Name != noSecrets {
		t.Fatalf("VPN secret: %v", err)
	}
}

func TestUnblockEvent(t *testing.T) {
	// struct rfkill_event: idx 0, RFKILL_TYPE_BLUETOOTH, RFKILL_OP_CHANGE_ALL,
	// soft 0, hard 0.
	if got := unblockEvent(rfkillTypeBluetooth); string(got) != string([]byte{0, 0, 0, 0, 2, 3, 0, 0}) {
		t.Fatalf("event %v", got)
	}
}

// usbID is the identifier of the device of the computer on that socket now,
// as the screen shows it.
func usbID(h *Host, name string) string {
	return "usb-" + agentipc.USBRef(name, agentipc.HostUSBMark(h.usbRoot, name))
}

// The device shown left, and another took its socket before the list was
// read again, or none: nothing is given, and the refusal says which is there.
func TestAttachOnlyTheDeviceShown(t *testing.T) {
	root := t.TempDir()
	plug := func(devnum, vendor string, function [3]string) {
		fakeUSB(t, root, "1-1", vendor, "5583", "", function)
		if err := os.WriteFile(filepath.Join(root, "1-1", "devnum"), []byte(devnum+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := &fakePassthrough{holders: map[settings.USBAddress]string{}}
	h := New()
	h.usbRoot, h.Passthrough = root, p
	plug("7", "0781", [3]string{"08", "06", "50"})
	h.refreshUSB(nil)
	shown := usbID(h, "1-1")
	p.running = []string{"debian"}
	h.HoldStorage(time.Minute)
	plug("8", "0782", [3]string{"08", "06", "50"})
	h.refreshUSB(nil)
	if err := h.AttachDevice(shown, "debian"); err == nil || err.Error() != "Ce périphérique a été débranché. Branché ici maintenant : Stockage USB." {
		t.Fatalf("another on its socket: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(root, "1-1")); err != nil {
		t.Fatal(err)
	}
	h.refreshUSB(nil)
	if err := h.AttachDevice(shown, "debian"); err == nil || err.Error() != "Ce périphérique n’est plus branché." {
		t.Fatalf("nothing on its socket: %v", err)
	}
	if len(p.holders) != 0 {
		t.Fatalf("given: %v", p.holders)
	}
}

// fakePassthrough records the USB devices given to the VMs.
type fakePassthrough struct {
	running []string
	holders map[settings.USBAddress]string
}

func (f *fakePassthrough) Running() []string { return f.running }
func (f *fakePassthrough) Holders() map[settings.USBAddress]string {
	return maps.Clone(f.holders)
}
func (f *fakePassthrough) AttachUSB(env string, a settings.USBAddress) error {
	f.holders[a.Place()] = env
	return nil
}
func (f *fakePassthrough) DetachUSB(env string, a settings.USBAddress) error {
	delete(f.holders, a.Place())
	return nil
}

func TestPassthrough(t *testing.T) {
	root := t.TempDir()
	stick := func(name, devnum string) {
		fakeUSB(t, root, name, "0781", "5583", "Ultra Fit", [3]string{"08", "06", "50"})
		for file, v := range map[string]string{"busnum": "1", "devnum": devnum} {
			if err := os.WriteFile(filepath.Join(root, name, file), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	p := &fakePassthrough{running: []string{"debian"}, holders: map[settings.USBAddress]string{{Bus: 1, Device: 7}: "debian"}}
	h := New()
	h.usbRoot, h.Passthrough = root, p
	// At the start, a stick still in Debian from an earlier session, and one
	// on the host, which stays there.
	stick("1-1", "7")
	stick("1-2", "8")
	h.refreshUSB(nil)
	if d := h.Snapshot().Devices; d[0].Attached != "debian" || d[1].Attached != "" {
		t.Fatalf("devices at the start %+v, want the first in Debian, the second on the host", d)
	}
	// Plugged while a file is looked for on the keys: it stays on the host.
	h.HoldStorage(time.Minute)
	stick("1-4", "10")
	h.refreshUSB(nil)
	if got := p.holders[settings.USBAddress{Bus: 1, Device: 10}]; got != "" {
		t.Fatalf("stick plugged for a file in %q, want the host", got)
	}
	if err := os.RemoveAll(filepath.Join(root, "1-4")); err != nil {
		t.Fatal(err)
	}
	h.HoldStorage(0)
	h.refreshUSB(nil)
	// Plugged later, with Debian running alone: it goes there.
	stick("1-3", "9")
	h.refreshUSB(nil)
	if got := p.holders[settings.USBAddress{Bus: 1, Device: 9}]; got != "debian" {
		t.Fatalf("new stick in %q, want Debian", got)
	}
	if err := h.AttachDevice(usbID(h, "1-2"), "ubuntu"); err == nil {
		t.Fatal("device given to a stopped environment")
	}
	if err := h.DetachDevice(usbID(h, "1-1")); err != nil {
		t.Fatal(err)
	}
	if _, held := p.holders[settings.USBAddress{Bus: 1, Device: 7}]; held {
		t.Fatal("detached stick still in the VM")
	}
	// Unplugged from the host while in Debian: the VM lets it go.
	if err := os.RemoveAll(filepath.Join(root, "1-3")); err != nil {
		t.Fatal(err)
	}
	h.refreshUSB(nil)
	if len(p.holders) != 0 {
		t.Fatalf("holders %v after the unplug, want none", p.holders)
	}
	// Debian stops: its devices are back on the host.
	if err := h.AttachDevice(usbID(h, "1-2"), "debian"); err != nil {
		t.Fatal(err)
	}
	p.running, p.holders = nil, map[settings.USBAddress]string{}
	h.Reconcile()
	if got := h.Snapshot().Devices[1].Attached; got != "" {
		t.Fatalf("stick in %q after Debian stopped, want the host", got)
	}
}

func TestFilterBuses(t *testing.T) {
	root := t.TempDir()
	fakeUSB(t, root, "1-1", "0781", "5583", "Ultra Fit", [3]string{"08", "06", "50"})
	for file, v := range map[string]string{"busnum": "1", "devnum": "7"} {
		if err := os.WriteFile(filepath.Join(root, "1-1", file), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := &fakePassthrough{running: []string{"debian"}, holders: map[settings.USBAddress]string{{Bus: 1, Device: 7}: "debian"}}
	h := New()
	h.usbRoot, h.Passthrough = root, p
	h.refreshUSB(nil)
	// The USB of Debian closes: the stick leaves the VM for the host.
	if err := h.Harden(settings.Hardening{Bus: func(environment, bus string) bool { return bus != settings.BusUSB }}); err != nil {
		t.Fatal(err)
	}
	if len(p.holders) != 0 || h.Snapshot().Devices[0].Attached != "" {
		t.Fatalf("stick still in Debian: holders %v, %+v", p.holders, h.Snapshot().Devices)
	}
	if got := h.PeripheralLevel(h.Snapshot(), "debian", settings.BusUSB); got != settings.PeripheralNone {
		t.Errorf("USB level %s, want none", got)
	}
	if err := h.AttachDevice(usbID(h, "1-1"), "debian"); err == nil {
		t.Error("stick given to Debian with its USB closed")
	}
}

// A rule of an islet comes before those of every islet; the policy alone lets
// in a device not recognized, in the islets it names.
func TestRulesOfAnIsletFirst(t *testing.T) {
	const display, stick = "usb:1234:9abc:", "usb:0781:5581:A1"
	h := New()
	places := func(environment string) (given, mine devices.Places) {
		given.All = settings.Rules{{Bus: settings.BusUSB, Kind: settings.KindStorage}}
		if environment == "debian" {
			given.Islet = settings.Rules{{Bus: settings.BusUSB, Identity: display, Allowed: true}, {Bus: settings.BusUSB, Identity: stick, Allowed: true}}
		}
		return given, mine
	}
	if err := h.Harden(settings.Hardening{
		Station: func(d settings.Device) string {
			given, mine := places("")
			return devices.Refusal(given, mine, d.Kind, d.Bus, d.Identity, false)
		},
		Environment: func(environment string, d settings.Device) bool {
			given, mine := places(environment)
			return devices.ToIslet(given, mine, d.Kind, d.Bus, d.Identity, false) == ""
		},
	}); err != nil {
		t.Fatal(err)
	}
	h.usb = []item{
		{ID: "display", Bus: settings.BusUSB, Kind: settings.KindUnknown, Identity: display, Paired: true, Connected: true},
		{ID: "stick", Bus: settings.BusUSB, Kind: settings.KindStorage, Identity: stick, Paired: true, Connected: true},
		{ID: "other", Bus: settings.BusUSB, Kind: settings.KindStorage, Identity: "usb:0781:5581:B2", Paired: true, Connected: true},
		{ID: "unread", Bus: settings.BusUSB, Kind: devices.KindUnreadable, Identity: display, Paired: true, Connected: true},
	}
	for _, d := range h.Snapshot().Devices {
		let := d.ID == "display" || d.ID == "stick"
		if let != (len(d.Allowed) == 1 && d.Allowed[0] == "debian" && d.Refusal == "") || !let && (len(d.Allowed) != 0 || d.Refusal == "") {
			t.Errorf("%s: %v, %q", d.ID, d.Allowed, d.Refusal)
		}
	}
}

// Phones in Bluetooth, admitted by default, are refused once the rules of
// the computer turn them off.
func TestPhonesTurnedOff(t *testing.T) {
	h := New()
	off := devices.Places{All: settings.Rules{{Bus: settings.BusBluetooth, Kind: settings.KindPhone}}}
	if err := h.Harden(settings.Hardening{
		Station: func(d settings.Device) string {
			return devices.Refusal(devices.Places{}, off, d.Kind, d.Bus, d.Identity, false)
		},
		Bus:         func(string, string) bool { return true },
		Environment: func(string, settings.Device) bool { return true },
	}); err != nil {
		t.Fatal(err)
	}
	h.bt.items = []item{
		{ID: "phone", Bus: settings.BusBluetooth, Kind: settings.KindPhone},
		{ID: "computer", Bus: settings.BusBluetooth, Kind: settings.KindComputer},
	}
	for _, d := range h.Snapshot().Devices {
		if (d.ID == "phone") != (d.Refusal != "") {
			t.Errorf("%s: refusal %q", d.ID, d.Refusal)
		}
	}
}

// An islet that starts gets back the devices it last had, and only those:
// not one left on the computer, taken from it, a key, or one of another.
func TestGiveBack(t *testing.T) {
	root := t.TempDir()
	device := func(name, vendor, devnum string, class [3]string) {
		fakeUSB(t, root, name, vendor, "0001", "", class)
		for file, v := range map[string]string{"busnum": "1", "devnum": devnum} {
			if err := os.WriteFile(filepath.Join(root, name, file), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	camera, other, ignored, stick := [3]string{"0e", "01", "00"}, [3]string{"ff", "00", "00"}, [3]string{"0e", "01", "00"}, [3]string{"08", "06", "50"}
	device("1-1", "1111", "2", camera)  // last in Debian
	device("1-2", "2222", "3", other)   // last in Ubuntu
	device("1-3", "3333", "4", ignored) // last in Debian, left on the computer
	device("1-4", "4444", "5", stick)   // last in Debian, a key
	p := &fakePassthrough{holders: map[settings.USBAddress]string{}}
	h := New()
	h.usbRoot, h.Passthrough = root, p
	h.RememberLast(map[string]string{"usb:1111:0001:": "debian", "usb:2222:0001:": "ubuntu", "usb:3333:0001:": "debian", "usb:4444:0001:": "debian"})
	h.refreshUSB(nil)
	if len(p.holders) != 0 {
		t.Fatalf("holders %v at the start, want none", p.holders)
	}
	if err := h.IgnoreDevice(usbID(h, "1-3")); err != nil {
		t.Fatal(err)
	}
	p.running = []string{"debian"}
	h.Reconcile()
	want := map[settings.USBAddress]string{{Bus: 1, Device: 2}: "debian"}
	if !maps.Equal(p.holders, want) {
		t.Fatalf("holders %v once Debian started, want %v", p.holders, want)
	}
	// Taken from Debian, it does not go back when Debian starts again.
	if err := h.DetachDevice(usbID(h, "1-1")); err != nil {
		t.Fatal(err)
	}
	p.running = nil
	h.Reconcile()
	p.running = []string{"debian"}
	h.Reconcile()
	if len(p.holders) != 0 {
		t.Fatalf("holders %v, want the camera taken from Debian left on the computer", p.holders)
	}
	// Already running, an islet gets nothing more at the next reading.
	h.mu.Lock()
	delete(h.ignored, usbID(h, "1-1"))
	h.last["usb:1111:0001:"] = "debian"
	h.mu.Unlock()
	h.Reconcile()
	if len(p.holders) != 0 {
		t.Fatalf("holders %v, want nothing given to Debian, running before", p.holders)
	}
}

// Asked to, no device goes by itself to an islet: neither plugged in with
// one islet running, nor back to the one it last served when it starts. The
// person still gives it herself.
func TestAskDevices(t *testing.T) {
	root := t.TempDir()
	device := func(name, vendor, devnum string) {
		fakeUSB(t, root, name, vendor, "0001", "", [3]string{"0e", "01", "00"})
		for file, v := range map[string]string{"busnum": "1", "devnum": devnum} {
			if err := os.WriteFile(filepath.Join(root, name, file), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	ask := true
	p := &fakePassthrough{holders: map[settings.USBAddress]string{}}
	h := New()
	h.usbRoot, h.Passthrough = root, p
	if err := h.Harden(settings.Hardening{Ask: func() bool { return ask }}); err != nil {
		t.Fatal(err)
	}
	h.RememberLast(map[string]string{"usb:1111:0001:": "debian"})
	device("1-1", "1111", "2") // last in Debian
	h.refreshUSB(nil)
	p.running = []string{"debian"}
	h.Reconcile()
	if len(p.holders) != 0 {
		t.Fatalf("holders %v once Debian started, want none", p.holders)
	}
	device("1-2", "2222", "3")
	h.refreshUSB(nil)
	if len(p.holders) != 0 {
		t.Fatalf("holders %v after a plug with Debian alone, want none", p.holders)
	}
	if err := h.AttachDevice(usbID(h, "1-2"), "debian"); err != nil {
		t.Fatal(err)
	}
	if got := p.holders[settings.USBAddress{Bus: 1, Device: 3}]; got != "debian" {
		t.Fatalf("given by the person to %q, want Debian", got)
	}
	// Back to automatic, the next device plugged in goes to Debian.
	ask = false
	device("1-3", "3333", "4")
	h.refreshUSB(nil)
	if got := p.holders[settings.USBAddress{Bus: 1, Device: 4}]; got != "debian" {
		t.Fatalf("plugged in automatic to %q, want Debian", got)
	}
}
