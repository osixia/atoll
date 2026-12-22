package policy

import (
	"fmt"
	"slices"
)

// The hardware the configuration of the computer cuts on our ISO
// (ARCHITECTURE.md 10, « Modules Linux »): each kind a fixed list of the
// drivers of Debian's kernel, which osixia-atoll-agent forbids with the
// modules of BlockedModules, by the same rules. The drivers shared with
// what starts a computer or carries its network are never in a list: the
// generic SD controllers (sdhci, sdhci_pci, sdhci_acpi, cqhci, mmc_core,
// mmc_block) also read the eMMC disk of some computers, and the MHI bus
// (mhi) also drives some Wi-Fi cards.
const (
	HardwareNFC      = "nfc"
	HardwareFireWire = "firewire"
	HardwareModem    = "modem"
	HardwareSDCard   = "sdCard"
)

// HardwareKinds are the kinds of hardware that can be cut, in the order of
// the page.
var HardwareKinds = []string{HardwareNFC, HardwareFireWire, HardwareModem, HardwareSDCard}

// hardwareModules are the drivers of each kind, by ModuleKey.
var hardwareModules = map[string][]string{
	// Contactless payment: the NFC stack and the readers on I2C, on the
	// management engine of Intel and on USB.
	HardwareNFC: {"nfc", "nci", "hci", "nfc_digital", "nxp_nci", "nxp_nci_i2c", "pn544", "pn544_mei", "mei_phy",
		"pn533", "pn533_usb", "port100", "nfcsim"},
	// The FireWire port: its controllers, its disks and its network;
	// FireWire sound and video need firewire_core.
	HardwareFireWire: {"firewire_core", "firewire_ohci", "firewire_sbp2", "firewire_net", "nosy"},
	// The built-in 4G/5G modem: on PCIe (MediaTek, Intel, Qualcomm MHI)
	// and on the USB of the computer.
	HardwareModem: {"wwan", "mtk_t7xx", "iosm", "mhi_pci_generic", "mhi_wwan_ctrl", "mhi_wwan_mbim", "mhi_net",
		"qmi_wwan", "cdc_mbim", "cdc_wdm", "huawei_cdc_ncm", "option", "qcserial", "sierra", "sierra_net", "usb_wwan", "hso", "ipw", "lg_vl600"},
	// The memory card reader of its own chip: Realtek, Alcor, TI, ENE, VIA,
	// Toshiba, Winbond, Ricoh, JMicron, and the Memory Stick.
	HardwareSDCard: {"rtsx_pci", "rtsx_pci_sdmmc", "rtsx_usb", "rtsx_usb_sdmmc", "rtsx_usb_ms", "alcor_pci", "alcor",
		"tifm_core", "tifm_7xx1", "tifm_sd", "tifm_ms", "cb710", "cb710_mmc", "via_sdmmc", "toshsd", "wbsd", "sdricoh_cs",
		"vub300", "ushc", "jmb38x_ms", "r592", "memstick", "mspro_block"},
}

// HardwareModules are the drivers of kind, nil for an unknown one.
func HardwareModules(kind string) []string { return slices.Clone(hardwareModules[kind]) }

// HardwareOffKinds are the kinds of hardware cut on the computer p.
func (p Computer) HardwareOffKinds() []string {
	if p.HardwareOff == nil {
		return nil
	}
	return p.HardwareOff.Value
}

// ForbiddenModules are the modules forbidden on the computer p: those of
// BlockedModules, then the drivers of the hardware cut, each once.
func (p Computer) ForbiddenModules() []string {
	names := slices.Clone(p.Modules())
	seen := map[string]bool{}
	for _, name := range names {
		seen[ModuleKey(name)] = true
	}
	for _, kind := range p.HardwareOffKinds() {
		for _, name := range hardwareModules[kind] {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names
}

func (p Computer) validateHardwareOff() error {
	seen := map[string]bool{}
	for _, kind := range p.HardwareOffKinds() {
		if !slices.Contains(HardwareKinds, kind) {
			return fmt.Errorf("matériel à couper %q inconnu", kind)
		}
		if seen[kind] {
			return fmt.Errorf("matériel à couper %q en double", kind)
		}
		seen[kind] = true
	}
	return nil
}
