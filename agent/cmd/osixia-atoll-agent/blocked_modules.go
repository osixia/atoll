package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/osixia/atoll/contracts/policy"
)

// blockedModulesPath is where modprobe reads the rules of the modules the
// administrator forbids (ARCHITECTURE.md 10, « Modules Linux »).
const blockedModulesPath = "/etc/modprobe.d/osixia-atoll-blocked.conf"

// neededModulesPath is the list of the modules our ISO loads before it locks
// their loading, kvm_intel and kvm_amd both, whatever the processor
// (ARCHITECTURE.md 6.0.1, « Chargement des modules verrouillé »), fixed
// when the system is built and signed with it: the only place
// osixia-atoll-agent reads them from, never a setting.
const neededModulesPath = "/usr/lib/osixia-atoll/needed-modules.conf"

// neededModules, set on our ISO only, reads the modules Atoll needs, by
// ModuleKey: none of them is ever forbidden (ARCHITECTURE.md 10, « Modules
// Linux »).
var neededModules func() (map[string]bool, error)

// readNeededModules reads the list at path strictly: a regular file, never
// through a link, 64 KiB at most, one valid module name a line, comments
// and blank lines aside; anything else refuses the whole list. Absent, the
// list is empty: an agent started with --installation=iso out of our ISO,
// in development.
func readNeededModules(path string) (map[string]bool, error) {
	data, err := readSmall(path, 64<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("modules needed by Atoll: %s unreadable", path)
	}
	needed := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if !policy.ValidModuleName(line) {
			return nil, fmt.Errorf("modules needed by Atoll: invalid line in %s", path)
		}
		needed[policy.ModuleKey(line)] = true
	}
	return needed, nil
}

// refuseNeededModules refuses, among names, a module Atoll needs that
// before does not forbid already: what the administrator adds; one already
// there, from the MDM or kept from before, is left to apply, which never
// writes it.
func refuseNeededModules(names, before []string) error {
	if neededModules == nil {
		return nil
	}
	known := map[string]bool{}
	for _, name := range before {
		known[policy.ModuleKey(name)] = true
	}
	var added []string
	for _, name := range names {
		if !known[policy.ModuleKey(name)] {
			added = append(added, name)
		}
	}
	if len(added) == 0 {
		return nil
	}
	needed, err := neededModules()
	if err != nil {
		log.Printf("blocked modules: %v", err)
		return errors.New("Impossible de vérifier les modules dont Osixia Atoll a besoin.")
	}
	for _, name := range added {
		if needed[policy.ModuleKey(name)] {
			return fmt.Errorf("Osixia Atoll a besoin du module %s.", name)
		}
	}
	return nil
}

// withoutNeededModules is names without the modules Atoll needs, which it
// gives apart.
func withoutNeededModules(names []string, needed map[string]bool) (kept, skipped []string) {
	for _, name := range names {
		if needed[policy.ModuleKey(name)] {
			skipped = append(skipped, name)
		} else {
			kept = append(kept, name)
		}
	}
	return kept, skipped
}

// blockedModules writes the modules the configuration of the computer
// forbids, named or drivers of the hardware cut (policy.ForbiddenModules),
// on our ISO only: in an added session the Linux is the person's.
// apply runs at the start of osixia-atoll-agent and after every change of the
// policies; one at a time, each writing the list of the moment, so the
// last change wins. A module Atoll needs is never written, whatever the
// configuration says: its function would fail at the next start.
type blockedModules struct {
	mu     sync.Mutex
	path   string
	names  func() []string
	needed func() (map[string]bool, error)
}

func (b *blockedModules) apply() {
	b.mu.Lock()
	defer b.mu.Unlock()
	names := b.names()
	if b.needed != nil && len(names) > 0 {
		// An unreadable list, a broken system, lifts no interdiction.
		if needed, err := b.needed(); err != nil {
			log.Printf("blocked modules: %v", err)
		} else {
			var skipped []string
			names, skipped = withoutNeededModules(names, needed)
			if len(skipped) > 0 {
				log.Printf("blocked modules: needed by Atoll, not blocked: %s", strings.Join(skipped, ", "))
			}
		}
	}
	if err := writeBlockedModules(b.path, names); err != nil {
		log.Printf("blocked modules: %v", err)
		return
	}
	loaded, _ := readSmall("/proc/modules", 4<<20)
	builtin, _ := readSmall(filepath.Join("/lib/modules", kernelRelease(), "modules.builtin"), 4<<20)
	still, inside := blockedModulesState(names, loaded, builtin)
	if len(still) > 0 {
		log.Printf("blocked modules: still loaded until the computer restarts: %s", strings.Join(still, ", "))
	}
	if len(inside) > 0 {
		log.Printf("blocked modules: part of the kernel, not blocked: %s", strings.Join(inside, ", "))
	}
}

// blockedModulesState gives, among names, those still loaded and those
// built into the kernel, which the rules do not block.
func blockedModulesState(names []string, procModules, builtin []byte) (loaded, inside []string) {
	l, in := policy.LoadedModules(procModules), policy.BuiltinModules(builtin)
	for _, name := range names {
		switch key := policy.ModuleKey(name); {
		case in[key]:
			inside = append(inside, name)
		case l[key]:
			loaded = append(loaded, name)
		}
	}
	return loaded, inside
}

// blockedModulesRules is the file of the rules for names, valid: each is
// refused by an install that fails, even when named explicitly.
func blockedModulesRules(names []string) []byte {
	var b bytes.Buffer
	b.WriteString("# Osixia Atoll: kernel modules forbidden by the administrator of this computer.\n")
	b.WriteString("# Written by osixia-atoll-agent from the configuration of the computer; changes here are lost.\n")
	for _, name := range names {
		fmt.Fprintf(&b, "blacklist %s\ninstall %s /bin/false\n", name, name)
	}
	return b.Bytes()
}

// writeBlockedModules writes the rules of names at path, atomically, or
// removes the file when there is none; never through a link.
func writeBlockedModules(path string, names []string) error {
	for _, name := range names {
		// Checked again: nothing else ever reaches the rules.
		if !policy.ValidModuleName(name) {
			return fmt.Errorf("invalid module name %q", name)
		}
	}
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if len(names) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	data := blockedModulesRules(names)
	if current, err := readSmall(path, 1<<20); err == nil && bytes.Equal(current, data) {
		return nil
	}
	file, err := os.CreateTemp(dir, ".osixia-atoll-blocked-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o644); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// The temporary name must not be one modprobe reads: it reads *.conf only.
	return os.Rename(file.Name(), path)
}

// kernelRelease is the release of the running kernel.
func kernelRelease() string {
	b, err := readSmall("/proc/sys/kernel/osrelease", 256)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
