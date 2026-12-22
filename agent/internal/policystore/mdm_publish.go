package policystore

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

const mdmInventory = "inventory"

// Signatures authenticate individual documents. The inventory additionally
// detects a missing file or mixed revisions in the local set. It is not a
// rollback counter. Boot tasks only need the first digest.
func (m *mdmState) inventory(systemOnly bool) []byte {
	h := sha256.New()
	for _, authority := range m.anchor.Authorities {
		fmt.Fprintf(h, "authority %x\n", sha256.Sum256(authority))
	}
	for _, authority := range m.anchor.Retired {
		fmt.Fprintf(h, "retired %x\n", sha256.Sum256(authority))
	}
	if m.fileRaw != nil {
		fmt.Fprintf(h, "file %x\n", sha256.Sum256(m.fileRaw))
	}
	fmt.Fprintf(h, "computer %s\n", m.anchor.Computer)
	if m.organization != nil {
		fmt.Fprintf(h, "organization %x\n", sha256.Sum256(m.organization.raw))
	}
	if m.computer != nil {
		fmt.Fprintf(h, "computer %x\n", sha256.Sum256(m.computer.raw))
	}
	system := h.Sum(nil)
	if systemOnly {
		return system
	}
	h.Reset()
	for _, id := range slices.Sorted(maps.Keys(m.people)) {
		fmt.Fprintf(h, "%s %x\n", id, sha256.Sum256(m.people[id].raw))
	}
	// The copies: none adds nothing, a set kept before them reads the same.
	for _, id := range slices.Sorted(maps.Keys(m.copies)) {
		fmt.Fprintf(h, "copy %s %x\n", id, sha256.Sum256(m.copies[id].raw))
	}
	// The lists: one removed would bring back an older one.
	lists := m.lists.Raw()
	for _, id := range slices.Sorted(maps.Keys(lists)) {
		fmt.Fprintf(h, "revocation %s %x\n", id, sha256.Sum256(lists[id]))
	}
	return h.Sum(system)
}

func (s *Store) checkInventory(m *mdmState, systemOnly bool) error {
	data, err := readPrivate(filepath.Join(s.dir, mdmDir, mdmInventory), 2*sha256.Size)
	if err != nil {
		return err
	}
	if len(data) != 2*sha256.Size {
		return errMDMInvalid
	}
	if systemOnly {
		data = data[:sha256.Size]
	}
	if !bytes.Equal(data, m.inventory(systemOnly)) {
		return errMDMInvalid
	}
	s.mdm = m
	return nil
}

// Publish one complete set by a single rename. A failure before the rename
// leaves the active directory intact. After it, memory must follow the new
// directory even if syncing the parent fails.
func (s *Store) publishMDM(next *mdmState) (bool, error) {
	stage, err := os.MkdirTemp(s.dir, ".mdm-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(stage)
	people := filepath.Join(stage, peopleDir)
	if err = os.Mkdir(people, 0700); err != nil {
		return false, err
	}
	anchor, err := marshalAnchor(next.anchor)
	if err != nil {
		return false, err
	}
	if err = writeBytes(filepath.Join(stage, mdmAnchorFile), anchor); err != nil {
		return false, err
	}
	if next.fileRaw != nil {
		if err = writeBytes(filepath.Join(stage, mdmOrgFile), next.fileRaw); err != nil {
			return false, err
		}
	}
	for name, doc := range map[string]*mdmDoc{organizationFile: next.organization, computerFile: next.computer} {
		if doc != nil {
			if err = writeBytes(filepath.Join(stage, name), doc.raw); err != nil {
				return false, err
			}
		}
	}
	for id, doc := range next.people {
		if !validPerson(id) {
			return false, errMDMInvalid
		}
		if err = writeBytes(filepath.Join(people, id+".json"), doc.raw); err != nil {
			return false, err
		}
	}
	if err = syncDir(people); err != nil {
		return false, err
	}
	if len(next.copies) != 0 {
		copies := filepath.Join(stage, copiesDir)
		if err = os.Mkdir(copies, 0700); err != nil {
			return false, err
		}
		for id, doc := range next.copies {
			if !validPerson(id) {
				return false, errMDMInvalid
			}
			if err = writeBytes(filepath.Join(copies, id+".json"), doc.raw); err != nil {
				return false, err
			}
		}
		if err = syncDir(copies); err != nil {
			return false, err
		}
	}
	if lists := next.lists.Raw(); len(lists) != 0 {
		revocation := filepath.Join(stage, revocationDir)
		if err = os.Mkdir(revocation, 0700); err != nil {
			return false, err
		}
		for id, raw := range lists {
			if err = writeBytes(filepath.Join(revocation, id+revocationExt), raw); err != nil {
				return false, err
			}
		}
		if err = syncDir(revocation); err != nil {
			return false, err
		}
	}
	if err = writeBytes(filepath.Join(stage, mdmInventory), next.inventory(false)); err != nil {
		return false, err
	}
	flags := uint(unix.RENAME_NOREPLACE)
	if s.mdm != nil {
		flags = unix.RENAME_EXCHANGE
	}
	if err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, filepath.Join(s.dir, mdmDir), flags); err != nil {
		return false, err
	}
	return true, syncDir(s.dir)
}
