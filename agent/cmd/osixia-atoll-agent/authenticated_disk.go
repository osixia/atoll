package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/firmware"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// The authenticated disk (ARCHITECTURE.md 6.0.1, « Chiffrement
// authentifié »), which the installation alone makes, when the
// organization file asks for it: root and data in LUKS2 with integrity,
// dm-crypt over dm-integrity.

// integrityName is the name libcryptsetup gives the integrity device under
// the opened volume name.
func integrityName(name string) string { return name + "_dif" }

// diskAuthenticated: root and data both opened over their integrity
// device; read from the kernel, never from a header or a file.
func diskAuthenticated(seal diskSeal) bool {
	for _, name := range []string{sealedVolumes[0], dataVolume} {
		if _, integrity, err := seal.under(name); err != nil || !integrity {
			return false
		}
	}
	return true
}

// checkDisks refuses root or data open otherwise than as the installation
// made them (osixia-atoll-install, authenticate.go): authenticated, and
// with the journal of dm-integrity, which the header of a volume, not
// authenticated itself, could leave out. Run by osixia-atoll-check-disks.service
// (system-builder), which the mount of data requires on such a computer
// alone: refused, data does not mount and osixia-atoll-agent does not start.
func checkDisks(ctx context.Context, seal diskSeal) error {
	for _, name := range []string{sealedVolumes[0], dataVolume} {
		if _, integrity, err := seal.under(name); err != nil {
			return err
		} else if !integrity {
			return fmt.Errorf("%s: opened without integrity", name)
		}
		if err := seal.checkTable(ctx, name, authenticatedCrypt); err != nil {
			return err
		}
		if err := seal.checkTable(ctx, integrityName(name), journaledIntegrity); err != nil {
			return err
		}
	}
	return nil
}

func (s diskSeal) checkTable(ctx context.Context, name string, right func([]string) bool) error {
	out, err := s.run(ctx, nil, "dmsetup", "table", name)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 1 || !right(strings.Fields(lines[0])) {
		return fmt.Errorf("%s: not authenticated as this computer was installed", name)
	}
	return nil
}

// authenticatedCrypt: « 0 SIZE crypt CIPHER KEY IV DEVICE OFFSET COUNT
// OPTIONS… », the key of 96 bytes named in the keyring or hidden.
func authenticatedCrypt(f []string) bool {
	return len(f) > 9 && f[0] == "0" && f[2] == "crypt" && f[3] == "capi:authenc(hmac(sha256),xts(aes))-plain64" &&
		strings.HasPrefix(f[4], ":96:") && slices.Contains(f[9:], "integrity:32:aead")
}

// journaledIntegrity: « 0 SIZE integrity DEVICE OFFSET TAG MODE COUNT
// OPTIONS… », tags of 32 bytes, J its journal: D, B, I and R go without.
func journaledIntegrity(f []string) bool {
	return len(f) > 7 && f[0] == "0" && f[2] == "integrity" && f[5] == "32" && f[6] == "J"
}

// authenticatedDiskAsked tells whether the organization file this computer
// follows asks for an authenticated disk: the one kept with the documents
// of its MDM, else the one kept in organizationDir. Checked when it came.
func authenticatedDiskAsked(organizationDir string, policies *policystore.Store) bool {
	raw := policies.MDMFile()
	if raw == nil {
		var err error
		if raw, err = readKept(filepath.Join(organizationDir, orgfile.Name)); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("authenticated disk: organization file: %v", err)
			}
			return false
		}
	}
	file, err := orgfile.Read(raw, time.Time{})
	return err == nil && file.AuthenticatedDisk
}

// diskState is what osixia-atoll-agent says of the authenticated disk.
type diskState struct {
	// authenticated, read once: only an installation changes it.
	authenticated bool
	// asked follows the organization file: refresh reads it again.
	asked atomic.Bool
	read  func() bool
	// damaged, once the kernel refused a sector since the start of the
	// computer.
	damaged atomic.Bool
	changed func()
}

func newDiskState(iso bool, seal diskSeal, asked func() bool, changed func()) *diskState {
	d := &diskState{read: asked, changed: changed}
	if !iso {
		// An added session installs no disk.
		d.read = func() bool { return false }
		return d
	}
	d.authenticated = diskEncrypted(seal) == enrollmentv1.DeviceFact_DEVICE_FACT_YES && diskAuthenticated(seal)
	d.refresh()
	return d
}

// refresh reads again whether it is asked, once another organization file
// is taken.
func (d *diskState) refresh() {
	asked := d.read()
	if d.asked.Swap(asked) != asked {
		d.changed()
	}
	if asked && !d.authenticated {
		log.Print("the organization file asks for an authenticated disk, which this computer does not have: only a new installation gives it")
	}
}

// shown is it among the protections of the computer: on; off, asked and
// not there; absent, neither.
func (d *diskState) shown() firmware.State {
	switch {
	case d.authenticated:
		return firmware.On
	case d.asked.Load():
		return firmware.Off
	}
	return firmware.Absent
}

// damage notes a sector the kernel refused.
func (d *diskState) damage() {
	if !d.damaged.Swap(true) {
		log.Print("disk: a sector is damaged or was changed, its reading refused")
		d.changed()
	}
}

// watch is what followKernel calls at each sector refused, nil without an
// authenticated disk: nothing to follow.
func (d *diskState) watch() func() {
	if !d.authenticated {
		return nil
	}
	return d.damage
}

// withDisk adds to every response the authenticated disk among the
// protections of the computer, and a sector refused as a grave anomaly of
// the bars (ARCHITECTURE.md 10.7). Not in ACTION_DIAGNOSTICS, whose
// components are fixed.
func withDisk(call func(context.Context, *agentv1.Request) *agentv1.Response, d *diskState) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response == nil {
			return nil
		}
		// Another organization file taken may ask otherwise.
		if r.Action == agentv1.Action_ACTION_USE_ORGANIZATION_FILE || r.Action == agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE {
			d.refresh()
		}
		if response.Firmware != nil {
			response.Firmware.AuthenticatedDisk = firmwareProtection(d.shown())
		}
		if r.Action != agentv1.Action_ACTION_DIAGNOSTICS && d.damaged.Load() {
			response.Diagnostics = append(response.Diagnostics, &agentv1.DiagnosticComponent{Id: "disk", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED})
		}
		return response
	}
}

// diskRefused is what dm-crypt writes for a sector whose tag does not
// match, at a bounded pace: only an authenticated volume has any.
const diskRefused = "INTEGRITY AEAD ERROR"

// diskRefusedBefore tells whether the kernel refused a sector since the
// start of the computer, before the journal was followed.
func diskRefusedBefore(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "/usr/bin/journalctl", "-k", "-b", "-q", "-n", "1", "-o", "cat",
		"--no-pager", "--grep="+diskRefused, "SYSLOG_FACILITY=0").Output()
	return err == nil && bytes.Contains(out, []byte(diskRefused))
}

// checkDisksOnly is osixia-atoll-agent --check-disks.
func checkDisksOnly(ctx context.Context) {
	if err := checkDisks(ctx, newDiskSeal()); err != nil {
		log.Printf("disks refused: %v", err)
		os.Exit(1)
	}
}
