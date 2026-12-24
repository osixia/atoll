package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/strictjson"
)

// The current state of a managed islet of a person who has not opened their
// space (ARCHITECTURE.md 8.6): read in their vault, opened read-only for the
// export, without starting nor changing the islet. What an open space would
// have repaired first is refused instead.

var (
	errClosedMismatch = errors.New("Un îlot ne peut pas être copié dans son état actuel : ses fichiers ne correspondent pas à ce que cet ordinateur a enregistré.")
	errClosedPending  = errors.New("Un îlot n’est pas prêt à être copié dans son état actuel. Ouvrez l’espace de sa personne, ouvrez cet îlot puis éteignez-le, et recommencez.")
	errClosedNoState  = errors.New("Un îlot repart de zéro à chaque ouverture : il ne peut être copié que dans son état de départ.")
	errClosedOpened   = errors.New("L’espace de cette personne a été ouvert pendant la copie. Recommencez.")
	errIsletTwice     = errors.New("Un îlot à exporter a des fichiers à deux endroits.")
)

// The firmware of an islet, within what its restore takes back
// (osixia-atoll-vault, parsePlan).
const (
	closedMaxNVRAM    = 8 << 20
	closedMaxTPMFile  = 1 << 20
	closedMaxTPMFiles = 16
	// closedTPMState is what a TPM keeps across starts, made at the first.
	closedTPMState = "tpm/tpm2-00.permall"
)

var closedTPMName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)

// isletState tells a file of the state of an islet, by its name in its
// directory.
func isletState(name string) bool {
	return name == "disk.qcow2" || name == "uefi-vars.fd" || name == "tpm" || strings.HasPrefix(name, "tpm/")
}

type closedIslet struct {
	tree *transferfiles.Tree
	// reference is the image under its disk, as the agent keeps it.
	reference  string
	nvram, tpm bool
	// started tells an islet that ran, here or before its restoration: it has
	// its firmware.
	started bool
}

// openClosedIslet checks the islet id of person, whose vault is opened for
// this export at source, and opens its directory. The list of the agent and
// the definition in libvirt say whose it is and what it stands on; the
// session, or the islet, wrote the rest.
func (t *policyTransfer) openClosedIslet(ctx context.Context, source exportSpace, person, id string) (_ *closedIslet, err error) {
	if t.islets == nil || t.islets.trusted == nil {
		return nil, errClosedMismatch
	}
	entries := t.islets.trusted.Entries()
	index := slices.IndexFunc(entries, func(e envlist.Entry) bool { return e.ID == id && e.Person == person })
	if index < 0 {
		return nil, errClosedMismatch
	}
	entry := entries[index]
	switch {
	case entry.Withdraw != "":
		return nil, errIsletWithdrawn
	case entry.Ephemeral:
		return nil, errClosedNoState
	case !entry.Islet || entry.DomainUUID == "" || entry.Defining || entry.QEMUUser <= 0:
		return nil, errClosedMismatch
	}
	definition := t.closedDefinition
	if definition == nil {
		definition = t.islets.managed.closedDefinition
	}
	defined, err := definition(ctx, entry)
	if err != nil {
		return nil, err
	}
	refused := func(err error) error {
		log.Printf("export of islet %s in a closed space: %v", id, err)
		return errClosedMismatch
	}
	folder, err := personaldir.OpenReadOnly(source.path, int(source.uid))
	if err != nil {
		return nil, refused(err)
	}
	defer folder.Close()
	storage, err := folder.ReadIsletStorage(id, int(defined.Uid), int(defined.Gid))
	if err != nil {
		return nil, refused(err)
	}
	tree, err := transferfiles.Under(storage, int(defined.Uid))
	if err != nil {
		return nil, refused(err)
	}
	defer func() {
		if err != nil {
			tree.Close()
		}
	}()
	// Libvirt gives them back to root when the islet stops; in this
	// directory, nobody but root and the islet writes.
	tree.TrustRoot("uefi-vars.fd")
	if err := closedSettled(tree); err != nil {
		return nil, err
	}
	backing, err := diskBacking(tree, "disk.qcow2")
	if err != nil {
		return nil, refused(err)
	}
	reference := entry.ReferenceOrImage()
	common := isletimages.Has(t.islets.images, reference) && backing == filepath.Join(agentipc.Images, reference, "reference.qcow2")
	own := t.imageDirectory(source.path, reference) != t.islets.images &&
		backing == filepath.Join(agentipc.IsletReferences, person, "images", reference, "reference.qcow2")
	if !common && !own {
		return nil, refused(errDiskParent)
	}
	return &closedIslet{tree: tree, reference: reference, nvram: defined.Nvram != "", tpm: defined.Tpm != "", started: !entry.Fresh || entry.Restored}, nil
}

// files are the disk and the firmware of the islet, together: one that ran
// and misses its firmware is refused, never exported without.
func (c *closedIslet) files(ctx context.Context) ([]transferfiles.File, error) {
	files, err := c.tree.Scan(ctx, func(name string, dir bool) bool {
		switch {
		case name == "disk.qcow2":
			return true
		case name == "uefi-vars.fd":
			return c.nvram
		case name == "tpm":
			return c.tpm
		}
		// The lock of the emulator and its temporary files stay behind.
		file, ok := strings.CutPrefix(name, "tpm/")
		return ok && c.tpm && !dir && closedTPMName.MatchString(file)
	})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	tpm := 0
	for _, f := range files {
		seen[f.Path] = true
		if f.Path == "uefi-vars.fd" && f.Size > closedMaxNVRAM {
			return nil, errClosedMismatch
		}
		if strings.HasPrefix(f.Path, "tpm/") {
			if tpm++; tpm > closedMaxTPMFiles || f.Size > closedMaxTPMFile {
				return nil, errClosedMismatch
			}
		}
	}
	if !seen["disk.qcow2"] {
		return nil, errClosedMismatch
	}
	if c.started && (c.nvram && !seen["uefi-vars.fd"] || c.tpm && !seen[closedTPMState]) {
		return nil, errClosedPending
	}
	return files, nil
}

// closedSettled refuses an islet with a reset, a change of version or a
// restoration begun and not finished: its next opening finishes it.
func closedSettled(tree *transferfiles.Tree) error {
	restore, err := tree.Read(".osixia-atoll-backups/disk.qcow2/restore.json")
	if err == nil {
		restore.Close()
		return errClosedPending
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errClosedMismatch
	}
	change, err := tree.Read("version-change.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errClosedMismatch
	}
	defer change.Close()
	raw, err := io.ReadAll(io.LimitReader(change, 4097))
	var journal struct {
		Change struct {
			ID    string `json:"id"`
			Kind  string `json:"kind"`
			Renew bool   `json:"renew"`
			Keep  bool   `json:"keep"`
		} `json:"change"`
		Phase string   `json:"phase"`
		Names []string `json:"names"`
	}
	if err != nil || len(raw) > 4096 || strictjson.Unmarshal(raw, &journal) != nil {
		return errClosedMismatch
	}
	if journal.Phase != "done" {
		return errClosedPending
	}
	return nil
}

// diskBacking gives the parent the header of the qcow2 name names, only to
// compare it: nothing is opened from it.
func diskBacking(tree *transferfiles.Tree, name string) (string, error) {
	f, err := tree.Read(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var header [20]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return "", transferfiles.ErrInvalid
	}
	offset, size := binary.BigEndian.Uint64(header[8:16]), binary.BigEndian.Uint32(header[16:20])
	// The name is in the first cluster, 2 MiB at most, of 1023 bytes at most.
	if string(header[:4]) != "QFI\xfb" || offset == 0 || offset > 2<<20 || size == 0 || size > 1023 {
		return "", transferfiles.ErrInvalid
	}
	backing := make([]byte, size)
	if _, err := f.ReadAt(backing, int64(offset)); err != nil {
		return "", transferfiles.ErrInvalid
	}
	return string(backing), nil
}

// closedDefinition reads the definition of the islet of entry, of a person
// whose space is closed: off, without a saved state, its files in its own
// directory. Unlike stoppedDefinition, it publishes and changes nothing.
func (m *managedIslets) closedDefinition(ctx context.Context, entry envlist.Entry) (*vaultv1.ManagedBackup, error) {
	if m == nil || !managedIsletID.MatchString(entry.ID) || !isletPilotUUID.MatchString(entry.DomainUUID) || !validPersonID(entry.Person) {
		return nil, errClosedMismatch
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	if d := m.registered(entry.ID); d != nil {
		if d.owner != entry.Person || d.uuid != entry.DomainUUID {
			return nil, errClosedMismatch
		}
		if !d.op.TryLock() {
			return nil, errClosedPending
		}
		defer d.op.Unlock()
	}
	if m.switchBegun(entry.ID) {
		return nil, errClosedPending
	}
	virsh, err := managedDomain(ctx, entry.ID, entry.DomainUUID)
	if err != nil {
		return nil, err
	}
	state, err := readPilotIsletState(ctx, virsh)
	if err != nil {
		return nil, err
	}
	if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
		return nil, errClosedPending
	}
	saved, err := isletVirsh(ctx, nil, "list", "--all", "--with-managed-save", "--uuid")
	if err != nil {
		return nil, err
	}
	if hasLine(saved, entry.DomainUUID) {
		return nil, errClosedPending
	}
	raw, err := isletVirsh(ctx, nil, "dumpxml", entry.DomainUUID, "--inactive")
	if err != nil {
		return nil, err
	}
	return closedFiles(raw, entry)
}

// closedFiles checks that raw defines the islet of entry over its own
// directory, under its own account.
func closedFiles(raw []byte, entry envlist.Entry) (*vaultv1.ManagedBackup, error) {
	defined, err := managedDiskDefinition(raw, entry.ID, entry.DomainUUID, uint32(entry.QEMUUser), diskForChange)
	if err != nil {
		return nil, errClosedMismatch
	}
	dir := filepath.Join(agentipc.IsletStorage, entry.Person, entry.ID)
	if defined.Disk != filepath.Join(dir, "disk.qcow2") ||
		defined.Nvram != "" && defined.Nvram != filepath.Join(dir, "uefi-vars.fd") ||
		defined.Tpm != "" && defined.Tpm != filepath.Join(dir, "tpm") {
		return nil, errClosedMismatch
	}
	return defined, nil
}

// stillClosed refuses the copy when the space of person was opened for them
// meanwhile: their islets could have run over the files read.
func (t *policyTransfer) stillClosed(ctx context.Context, person string, uid uint32) error {
	state, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Uid: uid, Person: person})
	if err != nil || state == nil || state.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return errVaultFailed
	}
	if state.Open {
		return errClosedOpened
	}
	return nil
}
