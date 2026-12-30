package devhardware

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixture struct{ root, mounts, swaps string }

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}
func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}
func newFixture(t *testing.T) fixture {
	t.Helper()
	root := t.TempDir()
	f := fixture{root: root, mounts: filepath.Join(root, "mountinfo"), swaps: filepath.Join(root, "swaps")}
	for _, dir := range []string{"bus/pci/devices", "bus/usb/devices", "kernel/iommu_groups", "dev/block", "class/block"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put(t, f.mounts, "1 0 0:1 / / rw - tmpfs tmpfs rw\n")
	put(t, f.swaps, "Filename Type Size Used Priority\n")
	return f
}
func (f fixture) pci(t *testing.T, id, class, group string) string {
	t.Helper()
	real := filepath.Join(f.root, "devices", id)
	put(t, filepath.Join(real, "class"), class)
	link(t, real, filepath.Join(f.root, "bus/pci/devices", id))
	if group != "" {
		dir := filepath.Join(f.root, "kernel/iommu_groups", group)
		link(t, real, filepath.Join(dir, "devices", id))
		link(t, dir, filepath.Join(real, "iommu_group"))
	}
	return real
}
func (f fixture) usb(t *testing.T, parent, bus, identity, class string) string {
	t.Helper()
	real := filepath.Join(parent, "usb1", bus)
	parts := strings.Split(identity, ":")
	put(t, filepath.Join(real, "idVendor"), parts[0])
	put(t, filepath.Join(real, "idProduct"), parts[1])
	link(t, real, filepath.Join(f.root, "bus/usb/devices", bus))
	iface := filepath.Join(real, bus+":1.0")
	put(t, filepath.Join(iface, "bInterfaceClass"), class)
	put(t, filepath.Join(iface, "bInterfaceSubClass"), "01")
	put(t, filepath.Join(iface, "bInterfaceProtocol"), "01")
	link(t, iface, filepath.Join(f.root, "bus/usb/devices", bus+":1.0"))
	return real
}
func (f fixture) plan(t *testing.T, current map[string]string) Plan {
	t.Helper()
	p, err := Discover(f.root, f.mounts, f.swaps, current, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNetworkSelectionKeepsMixedGroupsAndWiFiOffHostRelay(t *testing.T) {
	f := newFixture(t)
	f.pci(t, "0000:01:00.0", "0x028000", "1") // isolated Wi-Fi
	f.pci(t, "0000:02:00.0", "0x020000", "2")
	f.pci(t, "0000:02:00.1", "0x030000", "2") // shared GPU: no whole assignment
	if err := os.MkdirAll(filepath.Join(f.root, "bus/pci/devices/0000:02:00.0/net/eth-test"), 0700); err != nil {
		t.Fatal(err)
	}
	f.pci(t, "0000:03:00.0", "0x028000", "") // Wi-Fi cannot use the Ethernet relay
	p := f.plan(t, nil)
	if p.Values[Cards] != "0000:01:00.0" || p.Values[Relay] != "0000:02:00.0" {
		t.Fatalf("wrong network selection: %v", p)
	}
	p = f.plan(t, map[string]string{Relay: "0000:01:00.0"})
	if strings.Contains(p.Values[Cards], "0000:01:00.0") {
		t.Fatal("overrode an explicit assignment")
	}
}

func TestEthernetResettableOnlyByBusIsRelayedEvenIfSavedWhole(t *testing.T) {
	const wifi, wired = "0000:00:14.3", "0000:02:00.0"
	setup := func(t *testing.T, method string) fixture {
		f := newFixture(t)
		put(t, filepath.Join(f.pci(t, wifi, "0x028000", "6"), "reset_method"), "flr\n")
		real := f.pci(t, wired, "0x020000", "12")
		put(t, filepath.Join(real, "reset_method"), method+"\n")
		if err := os.MkdirAll(filepath.Join(real, "net/enp2s0"), 0700); err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, saved := range []map[string]string{nil, {Cards: wifi + "," + wired}} {
		p := setup(t, "bus").plan(t, saved)
		if p.Values[Cards] != wifi || p.Values[Relay] != wired {
			t.Fatalf("saved %v: wrong network selection: %v", saved, p.Values)
		}
	}
	// A card with its own reset stays whole: the relay is less isolated.
	if p := setup(t, "flr bus").plan(t, nil); !strings.Contains(p.Values[Cards], wired) || p.Values[Relay] != "" {
		t.Fatalf("card with FLR not given whole: %v", p.Values)
	}
	// Two cards of one group: neither whole if one of them is fragile.
	f := setup(t, "bus")
	put(t, filepath.Join(f.pci(t, "0000:02:00.1", "0x020000", "12"), "reset_method"), "flr\n")
	if p := f.plan(t, nil); strings.Contains(p.Values[Cards], "0000:02:00.1") {
		t.Fatalf("split an IOMMU group: %v", p.Values)
	}
}

func TestDeadCardIsLeftOutWithoutBlockingTheOthers(t *testing.T) {
	const wifi, wired = "0000:00:14.3", "0000:02:00.0"
	for _, saved := range []map[string]string{nil, {Cards: wifi + "," + wired}, {Cards: wifi, Relay: wired}} {
		f := newFixture(t)
		put(t, filepath.Join(f.pci(t, wifi, "0x028000", "6"), "config"), "\x86\x80")
		put(t, filepath.Join(f.pci(t, wired, "0x020000", "12"), "config"), "\xff\xff\xff\xff")
		p := f.plan(t, saved)
		if p.Values[Cards] != wifi || p.Values[Relay] != "" {
			t.Fatalf("saved %v: wrong network selection: %v", saved, p.Values)
		}
		if !strings.Contains(strings.Join(p.Notes, "\n"), wired+": not responding") {
			t.Fatalf("saved %v: dead card not reported: %v", saved, p.Notes)
		}
	}
}

func TestBluetoothControllerAndIndividualDevicesDoNotOverlap(t *testing.T) {
	f := newFixture(t)
	controller := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	f.usb(t, controller, "1-2", "8087:0026", "e0")
	f.usb(t, controller, "1-3", "1234:5678", "0e")
	p := f.plan(t, map[string]string{Devices: "1234:5678,4321:8765"})
	if !p.Bluetooth || p.Values[Controllers] != "0000:00:14.0" || p.Values[Devices] != "4321:8765" {
		t.Fatalf("wrong Bluetooth plan: %v", p)
	}
	p2 := f.plan(t, p.Values)
	if p2.Values[Controllers] != p.Values[Controllers] || p2.Values[Devices] != p.Values[Devices] {
		t.Fatal("plan not idempotent")
	}
}

func TestBluetoothNeverTakesSharedGPUOrStorageGroup(t *testing.T) {
	for _, class := range []string{"0x030000", "0x010802"} {
		t.Run(class, func(t *testing.T) {
			f := newFixture(t)
			c := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
			f.pci(t, "0000:00:14.1", class, "1")
			f.usb(t, c, "1-2", "8087:0026", "e0")
			if p := f.plan(t, nil); p.Values[Controllers] != "" {
				t.Fatalf("took mixed group: %v", p)
			}
		})
	}
}

func TestBluetoothKeepsMountedStorageIncludingDeviceMapper(t *testing.T) {
	for _, mapper := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "encrypted"}[mapper], func(t *testing.T) {
			f := newFixture(t)
			c := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
			f.usb(t, c, "1-2", "8087:0026", "e0")
			physical := filepath.Join(c, "usb1/1-3/block/sda/sda1")
			if err := os.MkdirAll(physical, 0700); err != nil {
				t.Fatal(err)
			}
			block := physical
			if mapper {
				block = filepath.Join(f.root, "devices/virtual/block/dm-0")
				link(t, physical, filepath.Join(block, "slaves/sda1"))
			}
			link(t, block, filepath.Join(f.root, "dev/block/8:1"))
			put(t, f.mounts, "1 0 8:1 / / rw - ext4 /dev/test rw\n")
			if p := f.plan(t, nil); p.Values[Controllers] != "" {
				t.Fatal("took mounted storage")
			}
		})
	}
}

func TestBluetoothKeepsSwapAndRefusesIncompleteStorageInventory(t *testing.T) {
	f := newFixture(t)
	c := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	f.usb(t, c, "1-2", "8087:0026", "e0")
	physical := filepath.Join(c, "usb1/1-3/block/sda")
	if err := os.MkdirAll(physical, 0700); err != nil {
		t.Fatal(err)
	}
	link(t, physical, filepath.Join(f.root, "class/block/sda"))
	node := filepath.Join(f.root, "nodes/sda")
	put(t, node, "")
	put(t, f.swaps, "Filename Type Size Used Priority\n"+node+" partition 100 0 -2\n")
	if p := f.plan(t, nil); p.Values[Controllers] != "" {
		t.Fatal("took a swap device")
	}
	for _, bad := range []string{"garbage\n", strings.Repeat("x", (2<<20)+1)} {
		put(t, f.mounts, bad)
		if p := f.plan(t, nil); p.Values[Controllers] != "" {
			t.Fatal("accepted incomplete mount inventory")
		}
	}
}

// A USB key the computer does not use goes with its controller; one that
// holds an open volume (LUKS, RAID, LVM), even unmounted, keeps it.
func TestUnusedKeyGoesWithItsController(t *testing.T) {
	f := newFixture(t)
	c := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	f.usb(t, c, "1-2", "8087:0026", "e0")
	physical := filepath.Join(c, "usb1/1-3/block/sda")
	if err := os.MkdirAll(filepath.Join(physical, "holders"), 0700); err != nil {
		t.Fatal(err)
	}
	link(t, physical, filepath.Join(f.root, "class/block/sda"))
	if p := f.plan(t, nil); p.Values[Controllers] != "0000:00:14.0" || p.USBKept != 0 {
		t.Fatalf("kept for an unused key: %v", p)
	}
	link(t, filepath.Join(f.root, "devices/virtual/block/dm-0"), filepath.Join(physical, "holders/dm-0"))
	if p := f.plan(t, nil); p.Values[Controllers] != "" || p.USBKept != USBDisk {
		t.Fatalf("took a key holding an open volume: %v", p)
	}
}

func TestDriverMissing(t *testing.T) {
	root := t.TempDir()
	card := "0000:03:00.0"
	driver := filepath.Join(root, "bus/pci/devices", card, "driver")
	if err := os.MkdirAll(driver, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := driverMissing(root, card, []string{"iwlwifi"}); got != "" {
		t.Fatalf("no module known, got %q", got)
	}
	if err := os.Symlink("../../../module/brcm-fmac", filepath.Join(driver, "module")); err != nil {
		t.Fatal(err)
	}
	if got := driverMissing(root, card, []string{"iwlwifi"}); got != "brcm_fmac" {
		t.Fatalf("got %q", got)
	}
	if got := driverMissing(root, card, []string{"brcm_fmac"}); got != "" {
		t.Fatalf("served, got %q", got)
	}
	if got := driverMissing(root, card, nil); got != "" {
		t.Fatalf("no image, got %q", got)
	}
}

// The Intel chipsets put their shared SRAM, without driver, in the IOMMU
// group of the USB controller (00:14.2 on the development laptop): the controller alone goes
// to the USB VM; with a driver on the memory, nothing does.
func TestBluetoothControllerBesideIdleChipsetMemory(t *testing.T) {
	f := newFixture(t)
	c := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	sram := f.pci(t, "0000:00:14.2", "0x050000", "1")
	f.usb(t, c, "1-10", "8087:0aaa", "e0")
	if p := f.plan(t, nil); p.Values[Controllers] != "0000:00:14.0" {
		t.Fatalf("controller beside idle memory: %v", p)
	}
	link(t, filepath.Join(f.root, "drivers/some"), filepath.Join(sram, "driver"))
	if p := f.plan(t, nil); p.Values[Controllers] != "" {
		t.Fatalf("took memory in use: %v", p)
	}
}

// Every USB controller goes to the USB VM, with no Bluetooth adapter.
func TestUSBControllerWithoutBluetooth(t *testing.T) {
	f := newFixture(t)
	f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	f.pci(t, "0000:00:14.2", "0x050000", "1")
	f.pci(t, "0000:00:1d.0", "0x0c0320", "2")
	p := f.plan(t, nil)
	if p.Bluetooth || p.Values[Controllers] != "0000:00:14.0,0000:00:1d.0" {
		t.Fatalf("controllers without Bluetooth: %v", p)
	}
}

// thunderbolt builds the controllers of USB-C ports: a USB controller and two
// USB4 controllers in one IOMMU group, and the PCIe port of each, as on the
// development laptop.
func (f fixture) thunderbolt(t *testing.T, linked bool) (nhi, port string) {
	t.Helper()
	f.pci(t, "0000:00:0d.0", "0x0c0330", "9")
	nhi = f.pci(t, "0000:00:0d.2", "0x0c0340", "9")
	f.pci(t, "0000:00:0d.3", "0x0c0340", "9")
	f.pci(t, "0000:00:07.2", "0x060400", "6")
	port = f.pci(t, "0000:00:07.0", "0x060400", "5")
	if linked {
		link(t, filepath.Join(f.root, "devices/virtual/devlink/link"), filepath.Join(nhi, "consumer:pci:0000:00:07.0"))
		link(t, filepath.Join(f.root, "devices/virtual/devlink/link2"), filepath.Join(f.root, "devices/0000:00:0d.3", "consumer:pci:0000:00:07.2"))
	}
	return nhi, port
}

// The Thunderbolt and USB4 controllers go with the USB controller of their
// group, when the PCIe ports of each are known; else the group stays.
func TestThunderboltGroupGoesWholeWithKnownPorts(t *testing.T) {
	f := newFixture(t)
	f.thunderbolt(t, true)
	if p := f.plan(t, nil); p.Values[Controllers] != "0000:00:0d.0,0000:00:0d.2,0000:00:0d.3" {
		t.Fatalf("Thunderbolt group: %v", p)
	}
	f = newFixture(t)
	f.thunderbolt(t, false)
	if p := f.plan(t, nil); p.Values[Controllers] != "" {
		t.Fatalf("given without its PCIe ports known: %v", p)
	}
}

// Once the USB VM holds them, their ports known by their mark.
func TestThunderboltHeldByTheVM(t *testing.T) {
	f := newFixture(t)
	nhi, port := f.thunderbolt(t, false)
	for _, pci := range []string{"0000:00:0d.0", "0000:00:0d.2", "0000:00:0d.3"} {
		link(t, filepath.Join(f.root, "bus/pci/drivers/vfio-pci"), filepath.Join(f.root, "devices", pci, "driver"))
	}
	put(t, filepath.Join(port, "driver_override"), HeldPort)
	put(t, filepath.Join(f.root, "devices/0000:00:07.2", "driver_override"), HeldPort)
	if got := ThunderboltPorts(f.root, filepath.Base(nhi)); len(got) != 2 || got[0] != "0000:00:07.0" || got[1] != "0000:00:07.2" {
		t.Fatalf("held ports: %v", got)
	}
	if p := f.plan(t, nil); p.Values[Controllers] != "0000:00:0d.0,0000:00:0d.2,0000:00:0d.3" {
		t.Fatalf("held Thunderbolt group: %v", p)
	}
}

// A disk behind a PCIe port of a Thunderbolt controller keeps its group.
func TestThunderboltKeptWithDiskBehindItsPort(t *testing.T) {
	f := newFixture(t)
	_, port := f.thunderbolt(t, true)
	disk := filepath.Join(port, "0000:2d:00.0/nvme/nvme0/nvme0n1")
	if err := os.MkdirAll(disk, 0700); err != nil {
		t.Fatal(err)
	}
	link(t, disk, filepath.Join(f.root, "class/block/nvme0n1"))
	if p := f.plan(t, nil); p.Values[Controllers] != "" {
		t.Fatalf("took a disk behind a Thunderbolt port: %v", p)
	}
}

// Why the USB controllers stay on the computer, for the page Protection.
func TestUSBKeptTellsWhy(t *testing.T) {
	f := newFixture(t)
	f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	if p := f.plan(t, nil); p.USBKept != 0 {
		t.Fatalf("kept without reason: %d", p.USBKept)
	}
	f.pci(t, "0000:00:14.1", "0x030000", "1")
	if p := f.plan(t, nil); p.USBKept != USBShared {
		t.Fatalf("shared group: %d", p.USBKept)
	}
	f = newFixture(t)
	c := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	physical := filepath.Join(c, "usb1/1-3/block/sda")
	if err := os.MkdirAll(physical, 0700); err != nil {
		t.Fatal(err)
	}
	link(t, physical, filepath.Join(f.root, "class/block/sda"))
	link(t, physical, filepath.Join(f.root, "dev/block/8:0"))
	put(t, f.mounts, "1 0 8:0 / / rw - ext4 /dev/test rw\n")
	if p := f.plan(t, nil); p.USBKept != USBDisk || p.Kept["0000:00:14.0"] != USBDisk {
		t.Fatalf("disk behind: %d %v", p.USBKept, p.Kept)
	}
	put(t, f.mounts, "garbage\n")
	if p := f.plan(t, nil); p.USBKept != USBInventory {
		t.Fatalf("disks not listed: %d", p.USBKept)
	}
}

// The kinds behind a controller kept: by their classes, once each, without
// the hubs nor the devices built in.
func TestPluggedKinds(t *testing.T) {
	f := newFixture(t)
	c := f.pci(t, "0000:00:14.0", "0x0c0330", "1")
	f.usb(t, c, "1-1", "04f2:b738", "0e")
	built := f.usb(t, c, "1-7", "06cb:00f0", "0e")
	put(t, filepath.Join(built, "removable"), "fixed")
	f.usb(t, c, "1-2", "346d:3281", "08")
	f.usb(t, c, "1-3", "2109:2811", "09")
	f.usb(t, c, "1-4", "0781:5581", "08")
	other := f.pci(t, "0000:00:0d.0", "0x0c0330", "2")
	f.usb(t, other, "3-1", "1050:0407", "0b")
	got := PluggedKinds(f.root, "0000:00:14.0")
	if strings.Join(got, ",") != "camera,storage" {
		t.Fatalf("kinds %v", got)
	}
}

// The memory card reader the Intel chipsets put in the IOMMU group of the
// USB controller goes with it, empty or not; never one that drives an
// internal memory, or a card the computer uses, nor a reader alone.
func TestCardReaderGoesWithItsUSBController(t *testing.T) {
	const usb, reader = "0000:00:14.0", "0000:00:14.5"
	for name, c := range map[string]struct {
		kind    string
		mounted bool
		want    string
		why     int
	}{
		"empty":        {want: usb + "," + reader},
		"card":         {kind: "SD\n", want: usb + "," + reader},
		"mounted card": {kind: "SD\n", mounted: true, why: USBDisk},
		"eMMC":         {kind: "MMC\n", why: USBShared},
		"network card": {kind: "SDIO\n", why: USBShared},
		"unknown":      {kind: "\n", why: USBShared},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.pci(t, usb, "0x0c0330", "4")
			f.pci(t, "0000:00:14.2", "0x050000", "4")
			sd := f.pci(t, reader, "0x080501", "4")
			f.pci(t, "0000:00:1a.0", "0x080501", "5")
			host := filepath.Join(sd, "mmc_host/mmc0")
			put(t, filepath.Join(host, "uevent"), "")
			if c.kind != "" {
				card := filepath.Join(host, "mmc0:1234")
				put(t, filepath.Join(card, "type"), c.kind)
				disk := filepath.Join(card, "block/mmcblk0")
				put(t, filepath.Join(disk, "size"), "2048")
				link(t, disk, filepath.Join(f.root, "class/block/mmcblk0"))
				link(t, disk, filepath.Join(f.root, "dev/block/179:0"))
			}
			if c.mounted {
				put(t, f.mounts, "1 0 179:0 / /media rw - vfat /dev/mmcblk0 rw\n")
			}
			if p := f.plan(t, nil); p.Values[Controllers] != c.want || p.USBKept != c.why {
				t.Fatalf("given %q, kept %d", p.Values[Controllers], p.USBKept)
			}
		})
	}
}
