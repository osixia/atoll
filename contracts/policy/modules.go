package policy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// The kernel modules the administrator forbids on this computer
// (ARCHITECTURE.md 10, « Modules Linux »): on our ISO only, osixia-atoll-agent
// writes them where modprobe reads its rules; in an added session the Linux
// is the person's, and nothing is written.

// MaxBlockedModules is the most modules forbidden.
const MaxBlockedModules = 64

var moduleName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// ModuleKey is the name of a module as the kernel compares it, a dash
// being an underscore.
func ModuleKey(name string) string { return strings.ReplaceAll(name, "-", "_") }

// ValidModuleName tells whether name may be forbidden: lowercase letters,
// digits, dashes and underscores only, so that nothing else ever reaches
// the rules of modprobe.
func ValidModuleName(name string) bool { return moduleName.MatchString(name) }

// Modules are the kernel modules forbidden on the computer p.
func (p Computer) Modules() []string {
	if p.BlockedModules == nil {
		return nil
	}
	return p.BlockedModules.Value
}

func (p Computer) validateBlockedModules() error {
	if len(p.Modules()) > MaxBlockedModules {
		return fmt.Errorf("Interdisez %d modules au plus.", MaxBlockedModules)
	}
	seen := map[string]bool{}
	for _, name := range p.Modules() {
		if !ValidModuleName(name) {
			return errors.New("Un nom de module ne contient que des minuscules sans accent, des chiffres, « - » et « _ », 64 au plus.")
		}
		if seen[ModuleKey(name)] {
			return fmt.Errorf("Le module %s est déjà interdit.", name)
		}
		seen[ModuleKey(name)] = true
	}
	return nil
}

// LoadedModules reads the names in /proc/modules, by ModuleKey.
func LoadedModules(procModules []byte) map[string]bool {
	loaded := map[string]bool{}
	for line := range bytes.Lines(procModules) {
		if fields := bytes.Fields(line); len(fields) > 0 {
			loaded[ModuleKey(string(fields[0]))] = true
		}
	}
	return loaded
}

// BuiltinModules reads the names in modules.builtin, one path a line
// (kernel/drivers/usb/storage/usb-storage.ko), by ModuleKey.
func BuiltinModules(builtin []byte) map[string]bool {
	modules := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(builtin))
	for scanner.Scan() {
		name := path.Base(strings.TrimSpace(scanner.Text()))
		if name, ok := strings.CutSuffix(name, ".ko"); ok && name != "" {
			modules[ModuleKey(name)] = true
		}
	}
	return modules
}
