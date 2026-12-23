package vminit

import (
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// The image of a system VM may carry the drivers of many network cards
// (sysvm_card in scripts/sysvm-image.sh), of which a computer has one or two.
// Only those of the cards present load: a loaded driver stays in memory, and
// the cards are all there when the VM starts. Lists of the image:
//
//	cards           driver, then its module files in load order
//	cards.alias     PCI pattern of the kernel, then the driver it asks for
//	cards.firmware  driver, then the beginning of the path of its firmware
const firmwareDir = "/lib/firmware"

// pciCard is a PCI device of the VM, as the kernel describes it.
type pciCard struct {
	address, modalias string
	bound             bool
}

// pciCards reads the PCI devices of the VM under sys.
func pciCards(sys string) ([]pciCard, error) {
	dirs, err := filepath.Glob(filepath.Join(sys, "bus/pci/devices/*"))
	if err != nil {
		return nil, err
	}
	var cards []pciCard
	for _, dir := range dirs {
		b, err := os.ReadFile(filepath.Join(dir, "modalias"))
		if err != nil {
			return nil, err
		}
		_, bound := os.Lstat(filepath.Join(dir, "driver"))
		cards = append(cards, pciCard{filepath.Base(dir), strings.TrimSpace(string(b)), bound == nil})
	}
	return cards, nil
}

// wantedDrivers finds the drivers that serve cards, by the patterns of
// aliases, and the network cards no driver of the image nor of the kernel
// serves.
func wantedDrivers(aliases string, cards []pciCard) (map[string]bool, []string) {
	wanted := map[string]bool{}
	var missing []string
	lines := strings.Split(aliases, "\n")
	for _, card := range cards {
		found := false
		for _, line := range lines {
			pattern, driver, ok := strings.Cut(line, " ")
			if !ok {
				continue
			}
			if match, err := path.Match(pattern, card.modalias); err == nil && match {
				wanted[strings.TrimSpace(driver)], found = true, true
			}
		}
		if !found && !card.bound && networkCard(card.modalias) {
			missing = append(missing, card.address+" "+card.modalias)
		}
	}
	return wanted, missing
}

// networkCard tells a PCI network controller, class 02, by its modalias.
func networkCard(modalias string) bool {
	_, rest, ok := strings.Cut(modalias, "bc")
	return ok && strings.HasPrefix(rest, "02")
}

// tableRows calls row with the first word of each line and the others.
func tableRows(table string, row func(key string, values []string)) {
	for _, line := range strings.Split(table, "\n") {
		if fields := strings.Fields(line); len(fields) > 1 {
			row(fields[0], fields[1:])
		}
	}
}

// cardModules lists, once each and in order, the module files of the drivers
// wanted; all of them when wanted is nil.
func cardModules(table string, wanted map[string]bool) []string {
	seen := map[string]bool{}
	var files []string
	tableRows(table, func(driver string, modules []string) {
		if wanted != nil && !wanted[driver] {
			return
		}
		for _, m := range modules {
			if !seen[m] {
				seen[m] = true
				files = append(files, m)
			}
		}
	})
	return files
}

// unusedFirmware lists the beginnings of firmware paths no driver wanted
// needs; none when wanted is nil.
func unusedFirmware(table string, wanted map[string]bool) []string {
	if wanted == nil {
		return nil
	}
	used := map[string]bool{}
	var order []string
	tableRows(table, func(driver string, prefixes []string) {
		for _, p := range prefixes {
			if _, known := used[p]; !known {
				used[p] = false
				order = append(order, p)
			}
			used[p] = used[p] || wanted[driver]
		}
	})
	var unused []string
	for _, p := range order {
		if !used[p] {
			unused = append(unused, p)
		}
	}
	return unused
}

// loadCards loads the drivers of the cards present. Without a reading of the
// cards, it loads them all: a VM short of memory shows, one without network
// does not say why. It gives what the image holds for the other cards back
// to the memory of the VM.
func loadCards() {
	table, err := os.ReadFile(filepath.Join(modules, "cards"))
	if err != nil {
		return // A VM without network cards.
	}
	aliases, err := os.ReadFile(filepath.Join(modules, "cards.alias"))
	var wanted map[string]bool
	if err == nil {
		var cards []pciCard
		if cards, err = pciCards("/sys"); err == nil {
			var missing []string
			wanted, missing = wantedDrivers(string(aliases), cards)
			for _, m := range missing {
				log.Printf("card %s: no driver in this image", m)
			}
		}
	}
	if err != nil {
		log.Printf("cards: %v: every driver loads", err)
	}
	for _, name := range cardModules(string(table), wanted) {
		if err := load(filepath.Join(modules, name)); err != nil {
			log.Printf("module %s: %v", name, err)
		}
	}
	firmware, err := os.ReadFile(filepath.Join(modules, "cards.firmware"))
	if err != nil {
		return
	}
	for _, prefix := range unusedFirmware(string(firmware), wanted) {
		files, _ := filepath.Glob(filepath.Join(firmwareDir, prefix) + "*")
		for _, f := range files {
			if err := os.RemoveAll(f); err != nil {
				log.Printf("firmware %s: %v", f, err)
			}
		}
	}
}

// logMemory tells on the console what the VM has left, its files included.
func logMemory() {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	var fields []string
	for _, line := range strings.Split(string(b), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok && (name == "MemTotal" || name == "MemAvailable" || name == "Shmem" || name == "Cached") {
			fields = append(fields, strings.Join(strings.Fields(line), " "))
		}
	}
	log.Printf("memory: %s", strings.Join(fields, ", "))
}

// logRequests marks an image built with SYSVM_LOG_MODULES: this agent then
// answers the kernel in place of modprobe, which no image has, and tells on
// the console the modules asked for in vain. The kernel asks in silence
// otherwise, and a missing module only shows as a failure further on.
const logRequests = "log-requests"

// watchModuleRequests makes the kernel call this program for its requests.
func watchModuleRequests() {
	if _, err := os.Stat(filepath.Join(modules, logRequests)); err != nil {
		return
	}
	if err := os.WriteFile("/proc/sys/kernel/modprobe", []byte(os.Args[0]), 0); err != nil {
		log.Printf("modules: requests not told: %v", err)
	}
}

// moduleRequest reads the name of a module in the arguments the kernel gives
// modprobe. Whatever asks may name it: only a short name, in plain characters,
// reaches the console.
func moduleRequest(args []string) (string, bool) {
	if len(args) != 3 || args[0] != "-q" || args[1] != "--" {
		return "", false
	}
	name := args[2]
	if len(name) > 96 {
		name = name[:96]
	}
	return strings.Map(func(r rune) rune {
		if r > ' ' && r < 0x7f {
			return r
		}
		return '?'
	}, name), true
}

// tellModuleRequest writes the module on the console of the VM.
func tellModuleRequest(name string) {
	console, err := os.OpenFile("/dev/console", os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer console.Close()
	_, _ = console.WriteString(time.Now().UTC().Format(dateFormat) + "module asked for, not in this image: " + name + "\n")
}
