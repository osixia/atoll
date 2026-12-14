package holders

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// ComputerFiles tells what the computer itself can do, from its own files: a
// root (/ in use, a directory in tests), never what a VM says.
type ComputerFiles struct {
	Root string
	// Release of the running kernel, for /lib/modules/<release>.
	Release string
}

// maxAliases bounds a file of module aliases: about 2 MiB on Ubuntu.
const maxAliases = 16 << 20

var pciName = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

func (c ComputerFiles) path(p string) string { return filepath.Join(c.Root, p) }

// IOMMU tells whether the IOMMU is on, which giving a card to a VM needs.
func (c ComputerFiles) IOMMU() bool {
	entries, err := os.ReadDir(c.path("sys/kernel/iommu_groups"))
	return err == nil && len(entries) > 0
}

// Has tells whether one of the programs exists, as a regular executable file.
func (c ComputerFiles) Has(programs ...string) bool {
	for _, p := range programs {
		info, err := os.Stat(c.path(p))
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return true
		}
	}
	return false
}

// Module tells whether the kernel of the computer has the module, loaded,
// built in or installed.
func (c ComputerFiles) Module(name string) bool {
	name = strings.ReplaceAll(name, "-", "_")
	if _, err := os.Stat(c.path(filepath.Join("sys/module", name))); err == nil {
		return true
	}
	found := false
	_ = c.eachLine("modules.builtin", func(line string) bool {
		base := strings.TrimSuffix(path.Base(line), ".ko")
		found = strings.ReplaceAll(base, "-", "_") == name
		return !found
	})
	if found {
		return true
	}
	_ = c.eachLine("modules.dep", func(line string) bool {
		module, _, _ := strings.Cut(line, ":")
		base := path.Base(module)
		for _, ext := range []string{".ko", ".ko.zst", ".ko.xz", ".ko.gz"} {
			base = strings.TrimSuffix(base, ext)
		}
		found = strings.ReplaceAll(base, "-", "_") == name
		return !found
	})
	return found
}

// Driver tells whether the kernel of the computer has a driver for the PCI
// device pci, from its modalias: an alias of an installed module, or of one
// built in.
func (c ComputerFiles) Driver(pci string) (bool, error) {
	if !pciName.MatchString(pci) {
		return false, errors.New("invalid PCI address")
	}
	data, err := readBounded(c.path(filepath.Join("sys/bus/pci/devices", pci, "modalias")), 256)
	if err != nil {
		return false, err
	}
	alias := strings.TrimSpace(string(data))
	if !strings.HasPrefix(alias, "pci:") || strings.ContainsAny(alias, " \t\n/") {
		return false, errors.New("invalid modalias")
	}
	found := false
	_ = c.eachLine("modules.alias", func(line string) bool {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "alias" && strings.HasPrefix(fields[1], "pci:") {
			if ok, _ := path.Match(fields[1], alias); ok {
				found = true
			}
		}
		return !found
	})
	if found {
		return true, nil
	}
	// Built in: modules.builtin.modinfo, entries module.alias=pattern
	// separated by zero bytes.
	modinfo, err := readBounded(c.modules("modules.builtin.modinfo"), maxAliases)
	if err != nil {
		return false, nil
	}
	for _, entry := range bytes.Split(modinfo, []byte{0}) {
		_, pattern, ok := strings.Cut(string(entry), ".alias=")
		if !ok || !strings.HasPrefix(pattern, "pci:") {
			continue
		}
		if ok, _ := path.Match(pattern, alias); ok {
			return true, nil
		}
	}
	return false, nil
}

func (c ComputerFiles) modules(name string) string {
	return c.path(filepath.Join("lib/modules", filepath.Base(c.Release), name))
}

// eachLine reads a file of /lib/modules line by line until each returns
// false.
func (c ComputerFiles) eachLine(name string, each func(string) bool) error {
	if c.Release == "" || strings.ContainsAny(c.Release, "/\x00") {
		return errors.New("invalid kernel release")
	}
	f, err := os.Open(c.modules(name))
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, maxAliases))
	scanner.Buffer(make([]byte, 4096), 4096)
	for scanner.Scan() {
		if !each(scanner.Text()) {
			return nil
		}
	}
	return scanner.Err()
}

func readBounded(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("file too large")
	}
	return data, nil
}

// NetworkManager tells whether the computer can drive its cards itself.
func (c ComputerFiles) NetworkManager() bool {
	return c.Has("usr/sbin/NetworkManager")
}

// BlueZ tells whether the computer has the Bluetooth stack.
func (c ComputerFiles) BlueZ() bool {
	return c.Has("usr/libexec/bluetooth/bluetoothd", "usr/lib/bluetooth/bluetoothd") && c.Module("bluetooth")
}
