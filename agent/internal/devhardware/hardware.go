// Package devhardware prepares hardware assignments for the explicit make dev
// installation. It only reads sysfs; agent/libvirt perform the handoff.
package devhardware

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/osixia/atoll/contracts/devices"
)

const (
	Cards       = "OSIXIA_ATOLL_NETVM_CARDS"
	Relay       = "OSIXIA_ATOLL_NETVM_RELAY"
	Controllers = "OSIXIA_ATOLL_USBVM_CONTROLLERS"
	Devices     = "OSIXIA_ATOLL_USBVM_DEVICES"
)

var pciName = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
var usbID = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)
var usbBus = regexp.MustCompile(`^[1-9][0-9]*-[1-9][0-9]*(\.[1-9][0-9]*)*$`)
var deviceNumber = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

// Why a USB controller stays on the computer, the most telling first.
const (
	USBShared    = 1 + iota // not separable: shared IOMMU group, unknown Thunderbolt ports
	USBDisk                 // a disk is behind it
	USBInventory            // the disks of the computer could not be listed
)

type Plan struct {
	Values    map[string]string
	Notes     []string
	Bluetooth bool
	// USBKept is why a USB controller stays on the computer, the most
	// telling of all (USBShared, USBDisk, USBInventory); 0 when none does.
	USBKept int
	// Kept are the USB controllers that stay on the computer, by PCI
	// address, with why (USBShared, USBDisk, USBInventory): what is plugged
	// behind them is not isolated, even while the USB VM holds the others.
	Kept map[string]int
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return "", fmt.Errorf("invalid hardware attribute %s", path)
	}
	return strings.TrimSpace(string(b)), nil
}

func valuesList(text string, valid *regexp.Regexp) ([]string, error) {
	var out []string
	for _, item := range strings.Split(strings.ToLower(text), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !valid.MatchString(item) || len(out) >= 128 {
			return nil, errors.New("invalid saved hardware list")
		}
		if !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out, nil
}

func attribute(root, pci, name string) string {
	v, _ := readSmall(filepath.Join(root, "bus/pci/devices", pci, name))
	return v
}

// group refuses mixed groups: a GPU, storage or another chipset function is
// never taken just to get a network card or a USB controller.
func group(root, pci string, allowed func(string) bool) []string {
	base, err := filepath.EvalSymlinks(filepath.Join(root, "bus/pci/devices", pci, "iommu_group"))
	if err != nil {
		return nil
	}
	groups, err := filepath.EvalSymlinks(filepath.Join(root, "kernel/iommu_groups"))
	if err != nil || !strings.HasPrefix(base, groups+string(os.PathSeparator)) {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(base, "devices"))
	if err != nil || len(entries) == 0 || len(entries) > 128 {
		return nil
	}
	var members []string
	for _, entry := range entries {
		id := entry.Name()
		if !pciName.MatchString(id) || !allowed(id) {
			return nil
		}
		members = append(members, id)
	}
	if !slices.Contains(members, pci) {
		return nil
	}
	return members
}

// USBController tells whether pci is a USB controller.
func USBController(root, pci string) bool { return usbController(root, pci) }

// CardReader tells whether pci is a memory card reader of the standard kind
// (SDHCI), which some chipsets put in the IOMMU group of their USB controller.
func CardReader(root, pci string) bool {
	return strings.HasPrefix(attribute(root, pci, "class"), "0x0805")
}

// internalMemory tells whether the reader pci drives a memory soldered in the
// computer (eMMC), which is a disk of the computer, used or not. A reader
// whose cards cannot be listed counts as one. Without a driver, or held by
// VFIO, it shows none: the USB VM never serves such a memory (card.go of its
// agent).
func internalMemory(root, pci string) bool {
	hosts, err := os.ReadDir(filepath.Join(root, "bus/pci/devices", pci, "mmc_host"))
	if os.IsNotExist(err) {
		return false
	}
	if err != nil {
		return true
	}
	for _, host := range hosts {
		dir := filepath.Join(root, "bus/pci/devices", pci, "mmc_host", host.Name())
		cards, err := os.ReadDir(dir)
		if err != nil {
			return true
		}
		for _, card := range cards {
			if !strings.HasPrefix(card.Name(), host.Name()+":") {
				continue
			}
			if kind, err := readSmall(filepath.Join(dir, card.Name(), "type")); err != nil || kind != "SD" {
				return true
			}
		}
	}
	return false
}

func usbController(root, pci string) bool {
	return strings.HasPrefix(attribute(root, pci, "class"), "0x0c03")
}

// idleMemory is a RAM function of the chipset that no driver of the computer
// uses, such as the shared SRAM (00:14.2) the Intel chipsets put in the IOMMU
// group of their USB controller: VFIO accepts the group while it has no
// driver, and refuses it, failing closed, if one ever takes it.
func idleMemory(root, pci string) bool {
	if attribute(root, pci, "class") != "0x050000" {
		return false
	}
	_, err := os.Lstat(filepath.Join(root, "bus/pci/devices", pci, "driver"))
	return os.IsNotExist(err)
}

// busyBlocks includes mounted filesystems (including device-mapper slaves)
// and swap devices. A failed inventory forbids taking USB controllers.
func busyBlocks(root, mounts, swaps string) ([]string, error) {
	var blocks []string
	readLines := func(path string, visit func([]string) error) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
		if err != nil || len(data) > 2<<20 {
			return errors.New("invalid storage inventory")
		}
		s := bufio.NewScanner(strings.NewReader(string(data)))
		count := 0
		for s.Scan() {
			count++
			if count > 8192 {
				return errors.New("too many mounted devices")
			}
			if err := visit(strings.Fields(s.Text())); err != nil {
				return err
			}
		}
		return s.Err()
	}
	mounted := false
	if err := readLines(mounts, func(f []string) error {
		if len(f) < 10 || !deviceNumber.MatchString(f[2]) || slices.Index(f[6:], "-") < 0 {
			return errors.New("invalid mount inventory")
		}
		mounted = true
		if !strings.HasPrefix(f[2], "0:") {
			path := filepath.Join(root, "dev/block", f[2])
			if _, err := filepath.EvalSymlinks(path); err != nil {
				return err
			}
			blocks = append(blocks, path)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if !mounted {
		return nil, errors.New("missing mount inventory")
	}
	header := false
	if err := readLines(swaps, func(f []string) error {
		if !header {
			if len(f) != 5 || f[0] != "Filename" || f[1] != "Type" {
				return errors.New("invalid swap inventory")
			}
			header = true
			return nil
		}
		if len(f) != 5 || f[1] != "partition" && f[1] != "file" {
			return errors.New("invalid swap inventory")
		}
		for _, number := range f[2:4] {
			if _, err := strconv.ParseUint(number, 10, 64); err != nil {
				return errors.New("invalid swap size")
			}
		}
		if _, err := strconv.ParseInt(f[4], 10, 32); err != nil {
			return errors.New("invalid swap priority")
		}
		if f[1] == "partition" {
			// Device mapper names resolve to their dm-N block device.
			name, err := filepath.EvalSymlinks(strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(f[0]))
			if err != nil {
				return err
			}
			blocks = append(blocks, filepath.Join(root, "class/block", filepath.Base(name)))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if !header {
		return nil, errors.New("missing swap inventory")
	}
	return blocks, nil
}

func blockUnder(block, controller string, seen map[string]bool) bool {
	path, err := filepath.EvalSymlinks(block)
	if err != nil {
		return true
	}
	if seen[path] || len(seen) >= 256 {
		return true
	}
	seen[path] = true
	if strings.HasPrefix(path, controller+string(os.PathSeparator)) {
		return true
	}
	slaves, err := filepath.Glob(filepath.Join(path, "slaves/*"))
	if err != nil {
		return true
	}
	for _, slave := range slaves {
		if blockUnder(slave, controller, seen) {
			return true
		}
	}
	return false
}

func networkClass(class string) bool { return class == "0x020000" || class == "0x028000" }

// driverMissing names the module driving a card on this computer when the image
// of the network VM lacks it. A card without a driver here, or held by VFIO, tells
// nothing, nor does a driver built into the kernel, which every VM has.
func driverMissing(root, card string, served []string) string {
	if served == nil {
		return ""
	}
	target, err := os.Readlink(filepath.Join(root, "bus/pci/devices", card, "driver", "module"))
	if err != nil {
		return ""
	}
	module := strings.ReplaceAll(filepath.Base(target), "-", "_")
	if module == "vfio_pci" || slices.Contains(served, module) {
		return ""
	}
	return module
}

// dead reads the device itself rather than sysfs attributes, which the kernel
// caches: a card off its bus answers all ones. Handing it to QEMU would block
// the start of the network VM, and so every other card, for minutes. A wired card
// answered again after 8 minutes, but kept falling off under its own driver
// until the computer restarted: an answer at one moment proves little.
func dead(root, pci string) bool {
	f, err := os.Open(filepath.Join(root, "bus/pci/devices", pci, "config"))
	if err != nil {
		return false
	}
	defer f.Close()
	id := make([]byte, 2)
	if _, err := io.ReadFull(f, id); err != nil {
		return false
	}
	return id[0] == 0xff && id[1] == 0xff
}

// busResetOnly is true when the device can only be reset through its whole
// bus. Each start of a VM resets a card it receives; a wired network card fell off
// its bus for minutes doing so (DPC containment) after surviving the same reset
// earlier, so one good try proves nothing.
func busResetOnly(root, pci string) bool {
	methods := strings.Fields(attribute(root, pci, "reset_method"))
	for _, method := range methods {
		if method != "bus" && method != "cxl_bus" {
			return false
		}
	}
	return len(methods) > 0
}

// carriesStorage tells whether a disk is behind controller; with usedOnly,
// only one used by the computer beyond what busyBlocks lists (mounted,
// swap): one that holds
// another, even unmounted, such as an open LUKS volume, a RAID or an LVM
// volume (holders). A USB key the computer does not use goes with its
// controller to the USB VM, which takes such keys: kept, it kept the whole
// controller on the computer, keyboards and webcam included, without a word
// (18 novembre 2026). A disk opened raw by a process alone is not seen; no
// VM of Osixia Atoll opens a disk of the computer. An inventory that cannot
// be read keeps the controller. Behind a PCIe port of a Thunderbolt
// controller, any disk counts: the port stays on the computer, which drives
// nothing there while the VM holds the controller, and the disk would be lost
// to both.
func carriesStorage(root, controller string, usedOnly bool) bool {
	entries, err := os.ReadDir(filepath.Join(root, "class/block"))
	if err != nil || len(entries) > 4096 {
		return true
	}
	for _, entry := range entries {
		path, err := filepath.EvalSymlinks(filepath.Join(root, "class/block", entry.Name()))
		if err != nil {
			return true
		}
		if !strings.HasPrefix(path, controller+string(os.PathSeparator)) {
			continue
		}
		if !usedOnly {
			return true
		}
		holders, err := os.ReadDir(filepath.Join(path, "holders"))
		if (err != nil && !os.IsNotExist(err)) || len(holders) > 0 {
			return true
		}
	}
	return false
}

// Discover adds missing assignments, keeping existing choices except for what
// would stop the network VM: a dead card, or an Ethernet card only a bus reset
// can reset, even saved as whole (an installation without --dev-hardware still
// assigns it whole). An Ethernet relay is the existing development fallback;
// Wi-Fi has no relay.
// Discover plans the assignments. served lists the drivers of the image of the
// network VM, nil when unknown.
func Discover(root, mounts, swaps string, existing map[string]string, served []string) (Plan, error) {
	p := Plan{Values: map[string]string{}}
	lists := map[string][]string{}
	for _, key := range []string{Cards, Relay, Controllers, Devices} {
		valid := pciName
		if key == Devices {
			valid = usbID
		}
		list, err := valuesList(existing[key], valid)
		if err != nil {
			return p, fmt.Errorf("%s: %w", key, err)
		}
		lists[key] = list
	}
	for _, id := range lists[Cards] {
		if slices.Contains(lists[Relay], id) {
			return p, fmt.Errorf("card %s is both whole and relayed", id)
		}
	}
	fragile := func(pci string) bool {
		return attribute(root, pci, "class") == "0x020000" && busResetOnly(root, pci)
	}
	lists[Relay] = slices.DeleteFunc(lists[Relay], func(id string) bool { return dead(root, id) })
	lists[Cards] = slices.DeleteFunc(lists[Cards], func(id string) bool { return dead(root, id) || fragile(id) })
	entries, err := os.ReadDir(filepath.Join(root, "bus/pci/devices"))
	if err != nil {
		return p, err
	}
	if len(entries) > 8192 {
		return p, errors.New("too many PCI devices")
	}
	for _, entry := range entries {
		id := entry.Name()
		if !pciName.MatchString(id) {
			continue
		}
		class := attribute(root, id, "class")
		if !networkClass(class) {
			continue
		}
		if dead(root, id) {
			p.Notes = append(p.Notes, "Network card "+id+": not responding, left out for now. Restart the computer, then run this again to use it.")
			continue
		}
		if slices.Contains(lists[Cards], id) || slices.Contains(lists[Relay], id) {
			if class == "0x028000" && busResetOnly(root, id) {
				p.Notes = append(p.Notes, "Wi-Fi card "+id+": resettable only through its bus, which may lose it; Wi-Fi has no relay.")
			}
			continue
		}
		unserved := driverMissing(root, id, served)
		if unserved != "" {
			p.Notes = append(p.Notes, "Network card "+id+": no "+unserved+" driver in the image of the network VM; not given to it.")
		}
		members := group(root, id, func(member string) bool {
			return networkClass(attribute(root, member, "class")) && !slices.Contains(lists[Relay], member) && !dead(root, member) && !fragile(member) && driverMissing(root, member, served) == ""
		})
		if len(members) > 0 {
			for _, member := range members {
				if !slices.Contains(lists[Cards], member) {
					lists[Cards] = append(lists[Cards], member)
				}
			}
			p.Notes = append(p.Notes, "Network card "+id+": whole PCI assignment to the network VM.")
			continue
		}
		names, _ := filepath.Glob(filepath.Join(root, "bus/pci/devices", id, "net/*"))
		// Relayed even where the policy forbids it: the network VM keeps it
		// off then, until the policy allows it (policy.NetworkKinds).
		if class == "0x020000" && len(names) == 1 {
			wireless, _ := filepath.Glob(filepath.Join(names[0], "wireless"))
			if len(wireless) == 0 {
				lists[Relay] = append(lists[Relay], id)
				p.Notes = append(p.Notes, "Ethernet card "+id+": development relay (host driver retained, less isolated).")
				continue
			}
		}
		p.Notes = append(p.Notes, "Network card "+id+": kept on the host; no safe supported automatic assignment.")
	}
	blocks, blockErr := busyBlocks(root, mounts, swaps)
	usbEntries, err := os.ReadDir(filepath.Join(root, "bus/usb/devices"))
	if err != nil {
		return p, err
	}
	if len(usbEntries) > 8192 {
		return p, errors.New("too many USB devices")
	}
	selected := map[string]bool{}
	for _, id := range lists[Controllers] {
		selected[id] = true
	}
	// A Bluetooth adapter only tells the Bluetooth VM has one to take: every
	// USB controller goes to the USB VM, whatever is plugged in
	// (ARCHITECTURE.md 11.6.1).
	for _, entry := range usbEntries {
		name := entry.Name()
		if !usbBus.MatchString(name) || len(name) > 64 {
			continue
		}
		ifaces, _ := filepath.Glob(filepath.Join(root, "bus/usb/devices", name+":*"))
		bluetooth := len(ifaces) > 0
		for _, iface := range ifaces {
			class, _ := readSmall(filepath.Join(iface, "bInterfaceClass"))
			sub, _ := readSmall(filepath.Join(iface, "bInterfaceSubClass"))
			proto, _ := readSmall(filepath.Join(iface, "bInterfaceProtocol"))
			bluetooth = bluetooth && class == "e0" && sub == "01" && proto == "01"
		}
		p.Bluetooth = p.Bluetooth || bluetooth
	}
	// Every USB controller, with its whole IOMMU group: the memory card reader
	// in it, which the USB VM reads as a USB drive, and its Thunderbolt or
	// USB4 controllers go with it, their PCIe ports staying on the computer,
	// which osixia-atoll-agent keeps from driving what appears there (usbvm.HoldPorts).
	for _, entry := range entries {
		controller := entry.Name()
		if !pciName.MatchString(controller) || selected[controller] || !usbController(root, controller) {
			continue
		}
		members := group(root, controller, func(member string) bool {
			return usbController(root, member) || Thunderbolt(root, member) || idleMemory(root, member) ||
				CardReader(root, member) && !internalMemory(root, member)
		})
		// An idle memory of the chipset stays without driver, outside any VM.
		members = slices.DeleteFunc(members, func(member string) bool { return idleMemory(root, member) })
		why, kind := "not alone in its IOMMU group", USBShared
		if len(members) > 0 && blockErr != nil {
			members, why, kind = nil, "the disks of the computer could not be listed", USBInventory
		}
		// What lies behind: the USB buses of the controllers, and the PCIe
		// ports of the Thunderbolt controllers, where a disk may be too.
		var behind, ports []string
		for _, member := range members {
			behind = append(behind, member)
			if Thunderbolt(root, member) {
				own := ThunderboltPorts(root, member)
				if len(own) == 0 {
					members, why, kind = nil, "its Thunderbolt controller "+member+" has no known PCIe port", USBShared
					break
				}
				behind = append(behind, own...)
				ports = append(ports, own...)
			}
		}
		for _, pci := range behind {
			if len(members) == 0 {
				break
			}
			parent, err := filepath.EvalSymlinks(filepath.Join(root, "bus/pci/devices", pci))
			if err != nil || carriesStorage(root, parent, !slices.Contains(ports, pci)) || slices.ContainsFunc(blocks, func(block string) bool { return blockUnder(block, parent, map[string]bool{}) }) {
				members, why, kind = nil, "a disk is behind it", USBDisk
			}
		}
		if len(members) == 0 {
			p.Notes = append(p.Notes, "USB controller "+controller+": kept on the host, "+why+".")
			p.USBKept = max(p.USBKept, kind)
			if p.Kept == nil {
				p.Kept = map[string]int{}
			}
			p.Kept[controller] = kind
			for _, member := range group(root, controller, func(string) bool { return true }) {
				selected[member] = true
			}
			continue
		}
		for _, member := range members {
			if !selected[member] {
				lists[Controllers] = append(lists[Controllers], member)
				selected[member] = true
			}
		}
		p.Notes = append(p.Notes, "USB controller "+controller+": assigned to the USB VM with its IOMMU group ("+strings.Join(members, ", ")+").")
	}
	// Devices on a whole controller must not also be passed individually.
	var kept []string
	for _, id := range lists[Devices] {
		under, outside := false, false
		for _, entry := range usbEntries {
			base := filepath.Join(root, "bus/usb/devices", entry.Name())
			vendor, _ := readSmall(filepath.Join(base, "idVendor"))
			product, _ := readSmall(filepath.Join(base, "idProduct"))
			if vendor+":"+product != id {
				continue
			}
			real, err := filepath.EvalSymlinks(base)
			if err != nil {
				return p, err
			}
			onController := false
			for path := real; path != filepath.Dir(path); path = filepath.Dir(path) {
				onController = onController || selected[filepath.Base(path)]
			}
			under, outside = under || onController, outside || !onController
		}
		if under && outside {
			return p, fmt.Errorf("USB identity %s occurs both on an assigned controller and outside it; select hardware explicitly", id)
		}
		if !under {
			kept = append(kept, id)
		}
	}
	lists[Devices] = kept
	for _, id := range lists[Controllers] {
		if slices.Contains(lists[Cards], id) || slices.Contains(lists[Relay], id) {
			return p, fmt.Errorf("PCI device %s assigned to both USB and network", id)
		}
	}
	for _, key := range []string{Cards, Relay, Controllers, Devices} {
		p.Values[key] = strings.Join(lists[key], ",")
		valid := pciName
		if key == Devices {
			valid = usbID
		}
		if _, err := valuesList(p.Values[key], valid); err != nil {
			return p, err
		}
	}
	if p.Values[Cards] == "" && p.Values[Relay] == "" {
		p.Notes = append(p.Notes, "No network card assigned: the network VM will stay disabled.")
	}
	if !p.Bluetooth {
		p.Notes = append(p.Notes, "No host USB Bluetooth adapter detected (an existing assigned controller is kept).")
	}
	return p, nil
}

// PluggedKinds lists the kinds of the USB devices behind the controller pci
// (contracts/devices, from the classes they declare, never their names),
// once each, in the order of their bus IDs: those the person plugged, the
// built-in ones (removable "fixed") and the hubs left out. Their interfaces
// show only on a device authorized: one that is not counts unknown.
func PluggedKinds(root, pci string) []string {
	controller, err := filepath.EvalSymlinks(filepath.Join(root, "bus/pci/devices", pci))
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(root, "bus/usb/devices"))
	if err != nil || len(entries) > 8192 {
		return nil
	}
	var kinds []string
	for _, entry := range entries {
		name := entry.Name()
		if !usbBus.MatchString(name) || len(name) > 64 {
			continue
		}
		dir, err := filepath.EvalSymlinks(filepath.Join(root, "bus/usb/devices", name))
		if err != nil || !strings.HasPrefix(dir, controller+string(os.PathSeparator)) {
			continue
		}
		if removable, _ := readSmall(filepath.Join(dir, "removable")); removable == "fixed" {
			continue
		}
		class, _ := readSmall(filepath.Join(dir, "bDeviceClass"))
		deviceClass, _ := strconv.ParseUint(class, 16, 8)
		var functions []devices.Interface
		ifaces, _ := filepath.Glob(filepath.Join(dir, name+":*"))
		for _, iface := range ifaces[:min(len(ifaces), 32)] {
			var values [3]uint64
			for i, file := range []string{"bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"} {
				text, _ := readSmall(filepath.Join(iface, file))
				values[i], _ = strconv.ParseUint(text, 16, 8)
			}
			functions = append(functions, devices.Interface{Class: int(values[0]), Subclass: int(values[1]), Protocol: int(values[2])})
		}
		kind, hub := devices.USBKind(int(deviceClass), functions)
		if hub || slices.Contains(kinds, kind) {
			continue
		}
		kinds = append(kinds, kind)
	}
	return kinds
}
