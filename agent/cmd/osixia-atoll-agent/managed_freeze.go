package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/portable"
)

var frozenPrint = regexp.MustCompile(`^[a-f0-9]{64}$`)

// freeze writes the state of the stopped islet as a personal image over its
// own (ARCHITECTURE.md 12.11): its account writes it, the agent keeps a
// hashed copy with the manifest of the signed image it descends from, and
// frozen.json, the image under it. The caller holds the islet's op lock.
func (m *managedIslets) freeze(ctx context.Context, id string, d *managedIslet, entry envlist.Entry) (string, error) {
	if m.privateSpace == nil {
		return "", errors.New("personal references unavailable")
	}
	reference := entry.ReferenceOrImage()
	personal := !isletimages.Has(isletimages.Images, reference)
	ctx, cancel := context.WithTimeout(ctx, agentipc.TransferRequestTime)
	defer cancel()
	report, err := d.backupWith(ctx, id, "freeze", "", 0, reference, personal, 0)
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
		defer stop()
		_, _ = d.backupWith(cleanup, id, "discard-frozen", "", 0, reference, personal, 0)
	}()
	if err != nil {
		return "", err
	}
	var written struct {
		Print string `json:"print"`
		Size  int64  `json:"size"`
	}
	if err := json.Unmarshal(report, &written); err != nil || !frozenPrint.MatchString(written.Print) || written.Size <= 0 {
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
		images = roots.Images()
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
	if err := isletimages.KeepFrozen(ctx, roots.Images(), written.Print, written.Size, manifest, signature, frozen, staged, int(d.display.hypervisorUID)); err != nil {
		return "", err
	}
	return written.Print, nil
}

// copyFirmware gives the stopped islet to the boot variables and TPM state
// of the stopped islet from, both of the person current: a process of the
// account of one streams them to a process of the account of the other.
func (m *managedIslets) copyFirmware(ctx context.Context, from string, source *managedIslet, to string, owners *envlist.List, current string) error {
	target := m.lookup(to)
	if target == nil || target == source || target.owner != current || !owners.Owned(to, current) {
		return errors.New("unknown target islet")
	}
	if !target.op.TryLock() {
		return errors.New("the target islet is busy")
	}
	defer target.op.Unlock()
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
	if _, err := isletimages.ReadMetadata(roots.Images(), print, isletimages.FrozenFile, 4096); err != nil {
		return errors.New("not a frozen image")
	}
	for _, other := range isletimages.List(roots.Images()) {
		raw, err := isletimages.ReadMetadata(roots.Images(), other, isletimages.FrozenFile, 4096)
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
		images = roots.Images()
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
func (m *managedIslets) exportStage(ctx context.Context, id string, d *managedIslet, entry envlist.Entry, transfer string, prepare bool) error {
	if portable.ExportStage(transfer) == "" {
		return errors.New("invalid transfer")
	}
	reference := entry.ReferenceOrImage()
	personal := !isletimages.Has(isletimages.Images, reference)
	action := "discard-stage"
	if prepare {
		action = "export-stage"
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.TransferRequestTime)
	defer cancel()
	_, err := d.backupWith(ctx, id, action, transfer, 0, reference, personal, 0)
	return err
}

// restore gives the new islet, never started, the disk and firmware the
// interface flattened in islets/work of the person's space, over the
// reference the agent verified at its creation.
func (m *managedIslets) restore(ctx context.Context, id string, d *managedIslet, entry envlist.Entry, work string) error {
	if !entry.Fresh || m.privateSpace == nil {
		return errors.New("only a new islet takes a restored disk")
	}
	space, err := m.privateSpace(d.owner)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.TransferRequestTime)
	defer cancel()
	b, err := d.stoppedDefinition(ctx, id, diskForChange)
	if err != nil {
		return err
	}
	b.ReferenceImage = entry.ReferenceOrImage()
	b.PersonalReference = !isletimages.Has(isletimages.Images, b.ReferenceImage)
	response, err := callVault(ctx, &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_MANAGED_RESTORE, Uid: m.sessionUIDValue(), Person: d.owner,
		ManagedBackup: b, WorkIslet: work, Space: space,
	})
	if err != nil {
		return err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New(response.GetBackupError())
	}
	return nil
}

// carry moves the directory of every managed islet of person between their
// space in clear and their vault (vault.carryIslet); each must be off.
func (m *managedIslets) carry(ctx context.Context, person, action string) error {
	for id, d := range m.all() {
		if d.owner != person {
			continue
		}
		d.op.Lock()
		err := m.carryOne(ctx, id, d, action)
		d.op.Unlock()
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	return nil
}

func (m *managedIslets) carryOne(ctx context.Context, id string, d *managedIslet, action string) error {
	check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	if virsh, err := managedDomain(check, id, d.uuid); err == nil {
		state, err := readPilotIsletState(check, virsh)
		if err != nil {
			return err
		}
		if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
			return errors.New("the islet is not off")
		}
	}
	if err := stopUnits(audioUnit(d.uuid), tpmUnit(d.uuid)); err != nil {
		return err
	}
	m.mu.RLock()
	owners := m.owners
	m.mu.RUnlock()
	uid := 0
	if owners != nil {
		for _, e := range owners.Entries() {
			if e.ID == id && e.Person == d.owner {
				uid = e.QEMUUser
			}
		}
	}
	gid, err := managedIsletGroup(uid)
	if err != nil {
		return err
	}
	response, err := callVault(ctx, &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_MANAGED_CARRY, Uid: m.sessionUIDValue(), Person: d.owner,
		ManagedStorage: &vaultv1.ManagedStorage{Id: id, Uid: uint32(uid), Gid: uint32(gid)},
		ManagedBackup:  &vaultv1.ManagedBackup{Action: action},
	})
	if err != nil {
		return err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New("the islet's directory could not be carried")
	}
	return nil
}
