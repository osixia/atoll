package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/personaldir"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/portable"
)

var frozenPrint = regexp.MustCompile(`^[a-f0-9]{64}$`)

// freeze writes the state of the stopped islet as a personal image over its
// own (ARCHITECTURE.md 12.11): its account writes it, the agent keeps a
// hashed copy with the manifest of the signed image it descends from, and
// frozen.json, the image under it. The caller holds the islet's op lock.
func (m *managedIslets) freeze(ctx context.Context, id string, d *managedIslet, entry envlist.Entry) (_ string, err error) {
	if m.privateSpace == nil {
		return "", errors.New("personal references unavailable")
	}
	reference := entry.ReferenceOrImage()
	ctx, cancel := context.WithTimeout(ctx, agentipc.TransferRequestTime)
	defer cancel()
	personal, err := d.personalReference(ctx, id, reference)
	if err != nil {
		return "", err
	}
	written, err := diskWritten(d.owner, id)
	if err != nil {
		return "", err
	}
	// What its account writes, then the copy the agent keeps of it.
	ctx, hold, err := computerRoom.take(ctx, computerRoom.own(2*written)...)
	if err != nil {
		return "", err
	}
	defer func() { err = hold.end(err) }()
	report, err := d.backupWith(ctx, id, "freeze", "", 0, reference, personal, 0)
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
		defer stop()
		_, _ = d.backupWith(cleanup, id, "discard-frozen", "", 0, reference, personal, 0)
	}()
	if err != nil {
		return "", err
	}
	var image struct {
		Print string `json:"print"`
		Size  int64  `json:"size"`
	}
	if err := json.Unmarshal(report, &image); err != nil || !frozenPrint.MatchString(image.Print) || image.Size <= 0 {
		return "", errors.New("invalid frozen image report")
	}
	space, err := m.privateSpace(d.owner)
	if err != nil {
		return "", err
	}
	roots, err := isletimages.OpenPrivate(space, m.sessionUID)
	if err != nil {
		return "", err
	}
	defer roots.Close()
	images := isletimages.Images
	if personal {
		images = personalImages(space)
	}
	manifest, err := isletimages.ReadMetadata(images, reference, "manifest.json", 64<<10)
	if err != nil {
		return "", err
	}
	signature, err := isletimages.ReadMetadata(images, reference, "manifest.sig", 4096)
	if errors.Is(err, os.ErrNotExist) {
		signature, err = nil, nil
	}
	if err != nil {
		return "", err
	}
	frozen, err := json.Marshal(struct {
		Parent  string `json:"parent"`
		From    string `json:"from"`
		Created int64  `json:"created"`
	}{reference, "", time.Now().Unix()})
	if err != nil {
		return "", err
	}
	staged := filepath.Join(agentipc.IsletStorage, d.owner, id, ".frozen.qcow2")
	if err := isletimages.KeepFrozen(ctx, roots.Images(), image.Print, image.Size, manifest, signature, frozen, staged, int(d.display.hypervisorUID)); err != nil {
		return "", err
	}
	return image.Print, nil
}

// diskWritten is what the disk of the islet takes, its backups included: the
// most a copy of its state takes. Its content is the islet's, never read
// here; the room is read again during the copy (roomHold).
func diskWritten(owner, id string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(agentipc.IsletStorage, owner, id, "disk.qcow2"), &st); err != nil {
		return 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Blocks < 0 {
		return 0, errors.New("invalid islet disk")
	}
	return uint64(st.Blocks) * 512, nil
}

// personalImages are the personal images kept in space, to read what stands
// beside them: isletimages.ReadMetadata follows no link, not even that of a
// descriptor (isletimages.Private.Images), which is for what is written.
func personalImages(space string) string {
	return filepath.Join(space, "islets", "references", "images")
}

// allowCopy lets the copy over the frozen image print, just made of the
// islet from, take the firmware of from, once.
func (m *managedIslets) allowCopy(from, print string) {
	m.copiesMu.Lock()
	defer m.copiesMu.Unlock()
	if m.copies == nil {
		m.copies = map[string]string{}
	}
	m.copies[from] = print
}

// takeCopy uses the authorization the last freeze of from gave, whatever
// follows: a copy that fails is removed, never given the firmware later.
func (m *managedIslets) takeCopy(from string) (string, bool) {
	m.copiesMu.Lock()
	defer m.copiesMu.Unlock()
	print, ok := m.copies[from]
	delete(m.copies, from)
	return print, ok
}

// copyFirmware gives the stopped islet to the boot variables and TPM state
// of the stopped islet from, both of the person current: a process of the
// account of one streams them to a process of the account of the other.
// Only to the copy just made of from (ARCHITECTURE.md 12.11): an islet never
// started over the image the last freeze of from made, once.
func (m *managedIslets) copyFirmware(ctx context.Context, from string, source *managedIslet, to string, owners *envlist.List, current string) error {
	target := m.lookup(to)
	if target == nil || target == source || target.owner != current || !owners.Owned(to, current) {
		return errors.New("unknown target islet")
	}
	if !target.op.TryLock() {
		return errors.New("the target islet is busy")
	}
	defer target.op.Unlock()
	print, ok := m.takeCopy(from)
	index := slices.IndexFunc(owners.Entries(), func(e envlist.Entry) bool { return e.ID == to && e.Person == current })
	if !ok || index < 0 {
		return errors.New("no copy of this islet to give its firmware")
	}
	if e := owners.Entries()[index]; !e.Fresh || e.Reference != print {
		return errors.New("the target islet is not the copy just made")
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
	defer cancel()
	definitions := make([]*vaultv1.ManagedBackup, 2)
	for i, side := range []struct {
		id string
		d  *managedIslet
	}{{from, source}, {to, target}} {
		b, err := side.d.stoppedDefinition(ctx, side.id, diskForChange)
		if err != nil {
			return err
		}
		definitions[i] = b
	}
	response, err := callVault(ctx, &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_MANAGED_FIRMWARE_COPY, ManagedBackup: definitions[0], ManagedTarget: definitions[1],
	})
	if err != nil {
		return err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New(response.GetBackupError())
	}
	return nil
}

// discardFrozen removes the frozen image print of person that a copy did not
// take (ARCHITECTURE.md 12.11), as an islet that is not managed leaves none:
// only one with its frozen.json, which no islet of hers stands on (used),
// nor another frozen image above it, whose disk it carries.
func (m *managedIslets) discardFrozen(person, print string, used func(string) bool) error {
	if m.privateSpace == nil || !frozenPrint.MatchString(print) {
		return errors.New("invalid frozen image")
	}
	if used(print) {
		return errors.New("an islet stands on this image")
	}
	space, err := m.privateSpace(person)
	if err != nil {
		return err
	}
	roots, err := isletimages.OpenPrivate(space, m.sessionUID)
	if err != nil {
		return err
	}
	defer roots.Close()
	images := personalImages(space)
	if _, err := isletimages.ReadMetadata(images, print, isletimages.FrozenFile, 4096); err != nil {
		return errors.New("not a frozen image")
	}
	for _, other := range isletimages.List(roots.Images()) {
		raw, err := isletimages.ReadMetadata(images, other, isletimages.FrozenFile, 4096)
		if err != nil {
			continue
		}
		var f struct {
			Parent string `json:"parent"`
		}
		if json.Unmarshal(raw, &f) != nil || f.Parent == print {
			return errors.New("another frozen image stands on this one")
		}
	}
	return isletimages.Remove(roots.Images(), print)
}

// switchUnfinished is switchBegun, or an answer that cannot be given: the
// history of the updates unreadable.
func (m *managedIslets) switchUnfinished(id string) bool {
	return m.switchBegun(id) || m.checkVersionChange != nil && m.checkVersionChange() != nil
}

// switchBegun tells whether the islet id has a change of version begun and
// not finished.
func (m *managedIslets) switchBegun(id string) bool {
	if m.prepared == nil {
		return false
	}
	p, ok := m.prepared(id)
	return ok && p.Started
}

// switchVersion puts the stopped islet on the new version the agent prepared
// for it, never one the interface names (ARCHITECTURE.md 11.2.1): its account
// makes a new disk beside the former, which replaces it, then its boot
// variables and TPM start again, as for a new islet. An islet over a frozen
// image takes no new version (ARCHITECTURE.md 12.11).
func (m *managedIslets) switchVersion(ctx context.Context, id string, d *managedIslet, entry envlist.Entry) error {
	if m.prepared == nil || m.privateSpace == nil || entry.Reference != "" {
		return errors.New("this islet takes no new version")
	}
	p, ok := m.prepared(id)
	if !ok || p.From != entry.Version || !frozenPrint.MatchString(p.Image) || (!p.Renew && !entry.InBaseState()) {
		return errors.New("no new version prepared for this islet")
	}
	personal := !isletimages.Has(isletimages.Images, p.Image)
	images := isletimages.Images
	if personal {
		space, err := m.privateSpace(d.owner)
		if err != nil {
			return err
		}
		roots, err := isletimages.OpenPrivate(space, m.sessionUID)
		if err != nil {
			return err
		}
		defer roots.Close()
		// ReadMetadata refuses magic links, including /proc/self/fd.
		images = filepath.Join(space, "islets", "references", "images")
	}
	raw, err := isletimages.ReadMetadata(images, p.Image, "manifest.json", 64<<10)
	if err != nil {
		return err
	}
	manifest, err := isletfile.ParseManifest(raw)
	if err != nil || manifest.Disk.SHA256 != p.Image || manifest.Disk.Capacity <= 0 {
		return errors.New("the new version does not match its manifest")
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
	defer cancel()
	if m.beginSwitch == nil || m.finishSwitch == nil {
		return errors.New("disk transaction tracking unavailable")
	}
	// A key can be revoked between download and installation. Once begun,
	// an interrupted replacement must finish with its original disk set.
	if !p.Started {
		if m.revokedKeys == nil {
			return errors.New("missing revocation policy")
		}
		if err := isletimages.CheckRevocations(images, isletimages.Images, p.Image, m.revokedKeys()); err != nil {
			return err
		}
	}
	if err := m.beginSwitch(id); err != nil {
		return err
	}
	argument, err := json.Marshal(versionChange{ID: p.Transaction, Kind: "switch", Renew: p.Renew, Keep: p.Keep})
	if err != nil {
		return err
	}
	_, err = d.backupWith(ctx, id, "switch", string(argument), 0, p.Image, personal, manifest.Disk.Capacity)
	if err != nil {
		return err
	}
	return m.finishSwitch(id)
}

// exportStage has the stopped islet's account write its current disk and
// firmware in its own directory for the export transfer (ARCHITECTURE.md
// 8.6), where the agent reads them; prepare false removes them.
func (m *managedIslets) exportStage(ctx context.Context, id string, d *managedIslet, entry envlist.Entry, transfer string, prepare bool) (err error) {
	if portable.ExportStage(transfer) == "" {
		return errors.New("invalid transfer")
	}
	reference, personal := entry.ReferenceOrImage(), false
	action := "discard-stage"
	if prepare {
		action = "export-stage"
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.TransferRequestTime)
	defer cancel()
	if prepare {
		if personal, err = d.personalReference(ctx, id, reference); err != nil {
			return err
		}
		written, err := diskWritten(d.owner, id)
		if err != nil {
			return err
		}
		held, hold, err := computerRoom.take(ctx, computerRoom.own(written)...)
		if err != nil {
			return err
		}
		ctx = held
		defer func() { err = hold.end(err) }()
	}
	_, err = d.backupWith(ctx, id, action, transfer, 0, reference, personal, 0)
	return err
}

// restore gives the new islet, never started, the disk and firmware of the
// current import (ARCHITECTURE.md 8.6): only an islet of the list the agent
// sealed when it applied the import, by its name of instance and image, and
// once. The service of the vault reads the files of the package and the
// islet's account checks each against its sealed print while it writes it,
// then rebuilds the disk over the reference the agent verified at its
// creation; the interface only names the islet. begin records the restore
// before the disk changes.
func (m *managedIslets) restore(ctx context.Context, id string, d *managedIslet, entry envlist.Entry, begin func() error) (err error) {
	if !entry.Fresh || m.privateSpace == nil || m.restoreSealer == nil {
		return errors.New("only a new islet takes a restored disk")
	}
	portableRestoreMu.Lock()
	defer portableRestoreMu.Unlock()
	space, err := m.privateSpace(d.owner)
	if err != nil {
		return err
	}
	folder, err := personaldir.Open(space, int(m.sessionUIDValue()))
	if err != nil {
		return err
	}
	defer folder.Close()
	sealed := m.restoreSealer.Seal(folder, d.owner)
	plan, done, err := takePortableRestore(sealed, entry.Instance, entry.Image, id, entry.Restored)
	if err != nil || done {
		return err
	}
	argument, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	// The capacity of its image: no layer of the import is smaller.
	images := isletimages.Images
	if !isletimages.Has(isletimages.Images, entry.Image) {
		roots, err := isletimages.OpenPrivate(space, m.sessionUID)
		if err != nil {
			return err
		}
		defer roots.Close()
		images = filepath.Join(space, "islets", "references", "images")
	}
	raw, err := isletimages.ReadMetadata(images, entry.Image, "manifest.json", 64<<10)
	if err != nil {
		return err
	}
	manifest, err := isletfile.ParseManifest(raw)
	if err != nil || manifest.Disk.SHA256 != entry.Image || manifest.Disk.Capacity <= 0 {
		return errors.New("the image of this islet does not match its manifest")
	}
	if m.revokedKeys == nil {
		return errors.New("missing revocation policy")
	}
	if err := isletimages.CheckRevocations(images, isletimages.Images, entry.Image, m.revokedKeys()); err != nil {
		return err
	}
	// Its files staged, then the disk made of them, before they go.
	size := plan.Disk.StoredSize()
	for _, f := range slices.Concat(plan.Layers, plan.Firmware) {
		size += f.StoredSize()
	}
	ctx, hold, err := computerRoom.take(ctx, computerRoom.own(2*uint64(max(size, 0)))...)
	if err != nil {
		return err
	}
	defer func() { err = hold.end(err) }()
	if err := begin(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.TransferRequestTime)
	defer cancel()
	// The disk made at its creation tells which copy it stands on; the one
	// restored takes its place over the same.
	personal, err := d.personalReference(ctx, id, entry.ReferenceOrImage())
	if err != nil {
		return err
	}
	b, err := d.stoppedDefinition(ctx, id, diskForChange)
	if err != nil {
		return err
	}
	b.ReferenceImage, b.PersonalReference = entry.ReferenceOrImage(), personal
	b.Capacity = manifest.Disk.Capacity
	b.Argument = string(argument)
	response, err := callVault(ctx, &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_MANAGED_RESTORE, Uid: m.sessionUIDValue(), Person: d.owner,
		ManagedBackup: b, Space: space,
	})
	if err != nil {
		return err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return restoreFailure(response.GetBackupError())
	}
	return consumePortableRestore(sealed, entry.Instance, id)
}

// restoreFailure is the message of the service of the vault, for the person.
type restoreFailure string

func (f restoreFailure) Error() string { return string(f) }
