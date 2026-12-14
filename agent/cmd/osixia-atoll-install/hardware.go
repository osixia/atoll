package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/osixia/atoll/agent/internal/devhardware"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

// What the checks read, moved by the tests: the kernel's view of the devices,
// its IOMMU groups, the virtualization device, the mounts and swaps, and the
// memory.
var (
	memInfo     = "/proc/meminfo"
	sysRoot     = "/sys"
	iommuGroups = "/sys/kernel/iommu_groups"
	kvmDevice   = "/dev/kvm"
	mountInfo   = "/proc/self/mountinfo"
	swapList    = "/proc/swaps"
)

// The way out for a computer our ISO cannot protect, said by every stop.
const elsewhere = "Sinon, Osixia Atoll peut s’ajouter à un ordinateur qui a déjà Linux."

// checkHardware stops the installation, before any question, on a computer
// our ISO cannot run on as it must (ARCHITECTURE.md 6.0, 11.6, « Prérequis
// matériel »): the memory, the IOMMU, the virtualization, and system VMs able
// to hold their functions.
func checkHardware() error {
	if err := checkMemory(); err != nil {
		return err
	}
	if err := checkIOMMU(); err != nil {
		return err
	}
	if err := checkVirtualization(); err != nil {
		return err
	}
	return checkSystemVMs()
}

// The memory our ISO asks: 8 GiB installed, for the reserve of the computer
// (2 GiB, policy.DefaultMemoryReserve), the system VMs (about 1.4 GiB) and an
// islet of 4 GiB. The kernel sees less than what is installed, the firmware
// and the integrated graphics keeping their share (about 1 GiB of 16 on the
// development laptop): 8 GiB installed counts from 6.5 GiB seen.
const (
	memoryAsked = 8
	memorySeen  = 6656 << 20
)

// checkMemory: below, the islets would not have room to start.
func checkMemory() error {
	seen, err := memTotal(memInfo)
	if err != nil {
		return fmt.Errorf("memory of this computer: %w", err)
	}
	if seen >= memorySeen {
		swapSize = swapFor(seen)
		return nil
	}
	return stopped(installv1.StopKind_STOP_KIND_HARDWARE, "Cet ordinateur n’a pas assez de mémoire",
		fmt.Sprintf("Osixia Atoll a besoin d’au moins %d Go de mémoire pour ouvrir ses îlots ; cet ordinateur en a moins.", memoryAsked),
		fmt.Errorf("MemTotal %d MiB, below %d MiB", seen>>20, memorySeen>>20))
}

// swapFor is the swap for memory seen: as much, rounded up to a gibibyte, up
// to maxSwapSize (ARCHITECTURE.md 6.0.1): the islets put in the background
// fit there all at once.
func swapFor(seen int64) int64 {
	return min((seen+1<<30-1)&^(1<<30-1), maxSwapSize)
}

// memTotal reads MemTotal, in bytes, from a meminfo file of at most 64 KiB.
func memTotal(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	s := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) != 3 || fields[0] != "MemTotal:" || fields[2] != "kB" {
			continue
		}
		kib, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kib <= 0 || kib > 1<<40 {
			return 0, errors.New("invalid MemTotal")
		}
		return kib << 10, nil
	}
	if err := s.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("no MemTotal")
}

// checkIOMMU: our ISO gives its controllers to the system VMs, which it
// cannot do without one.
func checkIOMMU() error {
	groups, err := os.ReadDir(iommuGroups)
	if err == nil && len(groups) > 0 {
		return nil
	}
	if err == nil {
		err = errors.New("no IOMMU group")
	}
	return stopped(installv1.StopKind_STOP_KIND_HARDWARE, "Un réglage de cet ordinateur manque",
		"Osixia Atoll a besoin de la virtualisation des périphériques, souvent appelée VT-d ou AMD-Vi, dans les réglages de démarrage de l’ordinateur. Activez-la, puis recommencez l’installation. "+elsewhere,
		errors.Join(errors.New(filepath.Base(iommuGroups)), err))
}

// checkVirtualization: the islets and the system VMs run under KVM, whose
// device the kernel makes only when the processor's virtualization is on.
func checkVirtualization() error {
	f, err := os.OpenFile(kvmDevice, os.O_RDWR, 0)
	if err == nil {
		f.Close()
		return nil
	}
	return stopped(installv1.StopKind_STOP_KIND_HARDWARE, "Un réglage de cet ordinateur manque",
		"Osixia Atoll a besoin de la virtualisation, souvent appelée VT-x, AMD-V ou SVM, dans les réglages de démarrage de l’ordinateur. Activez-la, puis recommencez l’installation. "+elsewhere,
		err)
}

// checkSystemVMs: the network VM and the USB VM can each take a card or a
// controller, by the rule osixia-atoll-agent applies (devhardware.Discover,
// ARCHITECTURE.md 11.6.5, « La VM peut tenir la fonction »). A computer
// without any network card, or any USB controller, has nothing to give and
// goes on. A USB controller kept for a disk behind it may hold the
// installation key, which leaves: only one kept for its IOMMU group stops.
func checkSystemVMs() error {
	plan, err := devhardware.Discover(sysRoot, mountInfo, swapList, nil, nil)
	if err != nil {
		return fmt.Errorf("devices of this computer: %w", err)
	}
	cards := pciWhere(sysRoot, func(pci, class string) bool { return class == "0x020000" || class == "0x028000" })
	controllers := pciWhere(sysRoot, func(pci, _ string) bool { return devhardware.USBController(sysRoot, pci) })
	given := func(key string) bool { return plan.Values[key] != "" }
	if len(cards) > 0 && !given(devhardware.Cards) && !given(devhardware.Relay) {
		return stopped(installv1.StopKind_STOP_KIND_HARDWARE, "Cet ordinateur ne permet pas de protéger son réseau",
			"Ses cartes réseau ne peuvent pas être mises à part du reste de l’ordinateur, comme Osixia Atoll le fait toujours ici. "+elsewhere,
			fmt.Errorf("no network card can go to the network VM: %s", strings.Join(cards, ", ")))
	}
	usbOK := given(devhardware.Controllers)
	for _, why := range plan.Kept {
		usbOK = usbOK || why != devhardware.USBShared
	}
	if len(controllers) > 0 && !usbOK {
		return stopped(installv1.StopKind_STOP_KIND_HARDWARE, "Cet ordinateur ne permet pas de protéger ses prises USB",
			"Elles ne peuvent pas être mises à part du reste de l’ordinateur, comme Osixia Atoll le fait toujours ici. "+elsewhere,
			fmt.Errorf("no USB controller can go to the USB VM: %s", strings.Join(controllers, ", ")))
	}
	return nil
}

// pciWhere lists the PCI devices that keep, by their address and class: the
// Ethernet and Wi-Fi cards that Discover considers, the USB controllers.
func pciWhere(root string, keep func(pci, class string) bool) []string {
	entries, err := os.ReadDir(filepath.Join(root, "bus/pci/devices"))
	if err != nil {
		return nil
	}
	var list []string
	for _, e := range entries {
		class, err := os.ReadFile(filepath.Join(root, "bus/pci/devices", e.Name(), "class"))
		if err == nil && keep(e.Name(), strings.TrimSpace(string(class))) {
			list = append(list, e.Name())
		}
	}
	return list
}
