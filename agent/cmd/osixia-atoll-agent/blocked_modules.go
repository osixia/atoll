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

// blockedModules writes the modules the configuration of the computer
// forbids, on our ISO only: in an added session the Linux is the person's.
// apply runs at the start of osixia-atoll-agent and after every change of the
// policies; one at a time, each writing the list of the moment, so the
// last change wins.
type blockedModules struct {
	mu    sync.Mutex
	path  string
	names func() []string
}

func (b *blockedModules) apply() {
	b.mu.Lock()
	defer b.mu.Unlock()
	names := b.names()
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
