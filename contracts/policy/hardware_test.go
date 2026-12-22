package policy

import (
	"slices"
	"testing"
)

func TestValidateHardwareOff(t *testing.T) {
	for _, ok := range [][]string{nil, {}, {HardwareNFC}, HardwareKinds} {
		if err := (Computer{HardwareOff: &Setting[[]string]{Value: ok}}).Validate(); err != nil {
			t.Fatalf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{""}, {"bluetooth"}, {"NFC"}, {HardwareModem, HardwareModem}} {
		if err := (Computer{HardwareOff: &Setting[[]string]{Value: bad}}).Validate(); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, err := ParseComputer([]byte(`{"hardwareOff":{"value":["firewire","sdCard"],"imposed":true}}`)); err != nil {
		t.Fatal(err)
	}
}

// Each kind is a list of valid names, by ModuleKey, without the drivers of
// what starts a computer or carries its network.
func TestHardwareModules(t *testing.T) {
	shared := []string{"sdhci", "sdhci_pci", "sdhci_acpi", "sdhci_uhs2", "cqhci", "mmc_core", "mmc_block", "mhi", "qrtr_mhi", "cdc_ncm", "cdc_ether", "cdc_acm", "usbcore", "usbhid", "rfkill", "gnss", "mei", "mei_me"}
	seen := map[string]string{}
	for _, kind := range HardwareKinds {
		names := HardwareModules(kind)
		if len(names) == 0 {
			t.Fatalf("%s: no driver", kind)
		}
		for _, name := range names {
			if !ValidModuleName(name) || ModuleKey(name) != name {
				t.Fatalf("%s: %q", kind, name)
			}
			if slices.Contains(shared, name) {
				t.Fatalf("%s: %s is shared", kind, name)
			}
			if other, ok := seen[name]; ok {
				t.Fatalf("%s in %s and %s", name, other, kind)
			}
			seen[name] = kind
		}
	}
	if len(hardwareModules) != len(HardwareKinds) || HardwareModules("bluetooth") != nil {
		t.Fatal("kinds and lists differ")
	}
}

// The forbidden modules are those named, then the drivers of the hardware
// cut, each once.
func TestForbiddenModules(t *testing.T) {
	c := Computer{
		BlockedModules: &Setting[[]string]{Value: []string{"usb-storage", "firewire-core"}},
		HardwareOff:    &Setting[[]string]{Value: []string{HardwareFireWire}},
	}
	want := []string{"usb-storage", "firewire-core", "firewire_ohci", "firewire_sbp2", "firewire_net", "nosy"}
	if got := c.ForbiddenModules(); !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if got := (Computer{}).ForbiddenModules(); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	// The lists are never changed through a result.
	got := (Computer{HardwareOff: &Setting[[]string]{Value: []string{HardwareNFC}}}).ForbiddenModules()
	got[0] = "x"
	if HardwareModules(HardwareNFC)[0] != "nfc" {
		t.Fatal("list changed")
	}
}
