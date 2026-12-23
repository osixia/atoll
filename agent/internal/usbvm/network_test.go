package usbvm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

func TestIsNetworkAdapter(t *testing.T) {
	functions := func(list ...*usbvmv1.Interface) *usbvmv1.Device { return &usbvmv1.Device{Interfaces: list} }
	for name, c := range map[string]struct {
		device *usbvmv1.Device
		want   bool
	}{
		"Realtek, functions of its own": {&usbvmv1.Device{VendorId: 0x0bda, ProductId: 0x8153, Interfaces: []*usbvmv1.Interface{{Class: 0xff}}}, true},
		"Ethernet":                      {functions(&usbvmv1.Interface{Class: 0x02, Subclass: 0x06}), true},
		"NCM":                           {functions(&usbvmv1.Interface{Class: 0x02, Subclass: 0x0d}), true},
		"RNDIS":                         {functions(&usbvmv1.Interface{Class: 0xe0, Subclass: 0x01, Protocol: 0x03}), true},
		"RNDIS, miscellaneous":          {functions(&usbvmv1.Interface{Class: 0xef, Subclass: 0x04, Protocol: 0x01}), true},
		"sound beside the network":      {functions(&usbvmv1.Interface{Class: 0x01}, &usbvmv1.Interface{Class: 0x02, Subclass: 0x06}), true},
		"serial port":                   {functions(&usbvmv1.Interface{Class: 0x02, Subclass: 0x02}), false},
		"Bluetooth":                     {functions(&usbvmv1.Interface{Class: 0xe0, Subclass: 0x01, Protocol: 0x01}), false},
		"sound":                         {functions(&usbvmv1.Interface{Class: 0x01}), false},
		"Realtek card reader":           {&usbvmv1.Device{VendorId: 0x0bda, ProductId: 0x0129, Interfaces: []*usbvmv1.Interface{{Class: 0xff}}}, false},
	} {
		if got := IsNetworkAdapter(c.device); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A network adapter never reaches an environment, started or not.
func TestAttachRefusesNetworkAdapter(t *testing.T) {
	m := &Manager{Passes: allPass, devices: []*usbvmv1.Device{{BusId: "1-2", Interfaces: []*usbvmv1.Interface{{Class: 0x02, Subclass: 0x06}}}}}
	if err := m.Attach("1-2", "debian"); err == nil {
		t.Fatal("attached")
	}
	if len(m.relays) != 0 {
		t.Fatal("relayed")
	}
}

// Each adapter has a socket of its own until it leaves; the others never.
func TestSyncNetwork(t *testing.T) {
	adapter := func(id string) *usbvmv1.Device {
		return &usbvmv1.Device{BusId: id, Interfaces: []*usbvmv1.Interface{{Class: 0x02, Subclass: 0x06}}}
	}
	sound := &usbvmv1.Device{BusId: "1-9", Interfaces: []*usbvmv1.Interface{{Class: 0x01}}}
	m := &Manager{Passes: allPass, Config: Config{NetworkSockets: []string{"/nonexistent/0", "/nonexistent/1"}}}
	defer m.syncNetwork(nil)
	m.syncNetwork([]*usbvmv1.Device{adapter("1-1"), sound, adapter("1-2"), adapter("1-3")})
	if len(m.networkLinks) != 2 || m.networkLinks["1-9"] != nil || m.networkLinks["1-3"] != nil {
		t.Fatalf("links: %v", m.networkLinks)
	}
	m.syncNetwork([]*usbvmv1.Device{adapter("1-2"), adapter("1-3")})
	if m.networkLinks["1-1"] != nil || m.networkLinks["1-3"] == nil || m.networkLinks["1-3"].socket != "/nonexistent/0" {
		t.Fatalf("links: %v", m.networkLinks)
	}
	m.syncNetwork(nil)
	if len(m.networkLinks) != 0 {
		t.Fatalf("links: %v", m.networkLinks)
	}
	// A Wi-Fi key stays idle: never an environment nor the network VM.
	key := &usbvmv1.Device{BusId: "1-4", Interfaces: []*usbvmv1.Interface{{Class: 0xef, Subclass: 0x04, Protocol: 0x02}}}
	if !IsNetworkAdapter(key) || !IsWiFiAdapter(key) {
		t.Fatal("not a Wi-Fi key")
	}
	m.syncNetwork([]*usbvmv1.Device{key})
	if len(m.networkLinks) != 0 {
		t.Fatalf("a Wi-Fi key in the network VM: %v", m.networkLinks)
	}
	m.devices = []*usbvmv1.Device{key}
	if err := m.Attach("1-4", "debian"); err == nil || !strings.Contains(err.Error(), "Wi-Fi") {
		t.Fatal(err)
	}
}

// Only the devices a network driver names exactly.
func TestReadKernelAdapters(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("modules.dep", "kernel/drivers/net/wireless/realtek/rtl8xxxu/rtl8xxxu.ko.zst: kernel/net/mac80211/mac80211.ko.zst\nkernel/drivers/net/usb/cdc-ncm.ko.zst:\nkernel/sound/usb/snd-usb-audio.ko.zst:\n")
	write("modules.alias", `alias usb:v0BDAp8179d*dc*dsc*dp*icFFiscFFipFFin* rtl8xxxu
alias usb:v0BDAp1234d*dc*dsc*dp*ic*isc*ip*in* cdc_ncm
alias usb:v0BDAp402Ed*dc*dsc*dp*ic*isc*ip*in* snd_usb_audio
alias usb:v12D1p*d*dc*dsc*dp*ic02isc06ipFFin* cdc_ncm
alias pci:v00008086d00000000sv*sd*bc*sc*i* rtl8xxxu
`)
	adapters, err := readKernelAdapters(dir)
	if err != nil {
		t.Fatal(err)
	}
	wired, known := adapters[0x0bda1234]
	if !adapters[0x0bda8179] || !known || wired || len(adapters) != 2 {
		t.Fatalf("%v", adapters)
	}
	if _, err := readKernelAdapters(filepath.Join(dir, "none")); err == nil {
		t.Fatal("no error without drivers")
	}
}

// The real drivers of this computer, when it has them: Wi-Fi and Ethernet,
// and no sound.
func TestKernelAdaptersOfThisComputer(t *testing.T) {
	adapters := kernelAdapters()
	if len(adapters) == 0 {
		t.Skip("no drivers to read")
	}
	if adapters[0x0bda402e] {
		t.Error("the sound of a dock taken for a network adapter")
	}
	if wifi, known := adapters[0x0bda8153]; !known || wifi {
		t.Error("the Ethernet of a dock taken for Wi-Fi")
	}
	if !adapters[0x0bda8179] {
		t.Error("a Wi-Fi key not known")
	}
	t.Logf("%d network adapters", len(adapters))
}
