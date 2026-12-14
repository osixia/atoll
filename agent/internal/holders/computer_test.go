package holders

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root, name, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestComputerFiles(t *testing.T) {
	root := t.TempDir()
	c := ComputerFiles{Root: root, Release: "7.0.0-test"}
	mods := "lib/modules/7.0.0-test/"
	write(t, root, mods+"modules.alias", "# Aliases\nalias pci:v00008086d00009DF0sv*sd*bc*sc*i* iwlwifi\nalias usb:v*p*d*dc*dsc*dp*ic0Eisc01ip00in* uvcvideo\n", 0o644)
	write(t, root, mods+"modules.builtin.modinfo", "ext4.alias=fs-ext4\x00xhci_pci.alias=pci:v*d*sv*sd*bc0Csc03i30*\x00", 0o644)
	write(t, root, mods+"modules.builtin", "kernel/drivers/usb/host/xhci-pci.ko\n", 0o644)
	write(t, root, mods+"modules.dep", "kernel/drivers/net/wireguard/wireguard.ko.zst: kernel/lib/crypto/libchacha.ko.zst\n", 0o644)
	write(t, root, "sys/bus/pci/devices/0000:00:14.3/modalias", "pci:v00008086d00009DF0sv00008086sd00000034bc02sc80i00\n", 0o444)
	write(t, root, "sys/bus/pci/devices/0000:00:14.0/modalias", "pci:v00008086d00009DEDsv00001028sd000008B7bc0Csc03i30\n", 0o444)
	write(t, root, "sys/bus/pci/devices/0000:00:1f.6/modalias", "pci:v00008086d000015D8sv00001028sd000008B7bc02sc00i00\n", 0o444)
	write(t, root, "usr/sbin/NetworkManager", "", 0o755)
	write(t, root, "usr/sbin/nft", "", 0o644)

	for pci, want := range map[string]bool{"0000:00:14.3": true, "0000:00:14.0": true, "0000:00:1f.6": false} {
		got, err := c.Driver(pci)
		if err != nil || got != want {
			t.Errorf("driver of %s: %v %v, want %v", pci, got, err, want)
		}
	}
	if _, err := c.Driver("../../etc"); err == nil {
		t.Error("invalid address accepted")
	}
	if !c.Module("wireguard") || !c.Module("xhci-pci") || c.Module("btusb") {
		t.Error("modules")
	}
	if !c.NetworkManager() || c.Has("usr/sbin/nft") || c.BlueZ() || c.IOMMU() {
		t.Error("programs: nft is not executable, no bluetoothd, no IOMMU groups")
	}
	if err := os.MkdirAll(filepath.Join(root, "sys/kernel/iommu_groups/0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !c.IOMMU() {
		t.Error("IOMMU groups not seen")
	}
	if (ComputerFiles{Root: root, Release: "../x"}).Module("wireguard") {
		t.Error("invalid release accepted")
	}
}
