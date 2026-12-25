package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/sysvm"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletdomain"
)

// errDiskParent refuses a disk whose header names another parent than the
// reference the agent keeps for its islet: rewritten by the islet, or made
// for another image.
var errDiskParent = errors.New("the disk names another parent than its reference")

// errDiskReference refuses a disk whose reference, kept by the agent for
// its islet, is not on this computer: nothing says its disk is damaged.
var errDiskReference = errors.New("the reference of the disk is not on this computer")

var errDiskChain = errors.New("an image under the disk is missing")

// diskChainRefusal is what the person reads when the disk chain of an islet
// could not be written before its start: a header that names another parent
// will refuse every start until the islet is reset, advised only when
// resettable allows it; anything else (vault or libvirt that does not answer,
// an image being written) may pass on a retry.
func diskChainRefusal(err error, resettable func() bool) string {
	if errors.Is(err, errDiskParent) {
		if !resettable() {
			return "Le disque de cet îlot est abîmé : il ne peut plus démarrer. Demandez de l’aide."
		}
		return "Le disque de cet îlot est abîmé : il ne peut plus démarrer. Vous pouvez le réinitialiser."
	}
	return "Impossible de préparer le disque de cet îlot pour le démarrage. Réessayez."
}

// isletDiskChain gives the files under the disk of an islet over reference,
// nearest first, as its QEMU opens them: the reference, the frozen images
// under it (frozen.json), then the image they descend from and those under it
// (isletimages.Chain), each in the common images or in own, the personal
// images of its person published for their islets (agentipc.IsletReferences).
// parent is what the header of the disk names: only compared, never followed;
// refused unless it is the reference, where the agent keeps it
// (errDiskParent), a reference absent from this computer refused apart
// (errDiskReference).
func isletDiskChain(common, own, reference, parent string) ([]string, error) {
	layer := func(dir, print string) string { return filepath.Join(dir, print, "reference.qcow2") }
	locate := func(print string) (string, error) {
		for _, dir := range []string{common, own} {
			if isletimages.Has(dir, print) {
				return dir, nil
			}
		}
		return "", errDiskChain
	}
	dir, err := diskReferenceDir(common, own, reference, parent)
	if err != nil {
		return nil, err
	}
	chain := []string{parent}
	print := reference
	seen := map[string]bool{print: true}
	for {
		raw, err := isletimages.ReadMetadata(dir, print, isletimages.FrozenFile, 4096)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, err
		}
		var f struct {
			Parent string `json:"parent"`
		}
		if json.Unmarshal(raw, &f) != nil || !frozenPrint.MatchString(f.Parent) || seen[f.Parent] || len(chain) == isletdomain.MaxBackingChain {
			return nil, errors.New("invalid frozen image")
		}
		seen[f.Parent] = true
		if dir, err = locate(f.Parent); err != nil {
			return nil, err
		}
		print = f.Parent
		chain = append(chain, layer(dir, print))
	}
	parents, err := isletimages.Chain(dir, common, print)
	if err != nil {
		return nil, err
	}
	for _, p := range parents {
		at, err := locate(p)
		if err != nil {
			return nil, err
		}
		if seen[p] || len(chain) == isletdomain.MaxBackingChain {
			return nil, errors.New("invalid image chain")
		}
		seen[p] = true
		chain = append(chain, layer(at, p))
	}
	return chain, nil
}

// resetReferenceRefusal is what the person reads when a reset has no image to
// start from.
func resetReferenceRefusal(err error) string {
	if errors.Is(err, errDiskReference) {
		return "L’image d’origine de cet îlot n’est plus sur cet ordinateur."
	}
	return "Le disque de cet îlot n’a pas pu être préparé. Réessayez."
}

// resetReference tells whether the stopped islet id is reset over the
// personal copy of its reference, the common one coming first: both are the
// same bytes. The disk thrown away is not asked, unlike personalReference:
// it may be damaged, and what its header says does not count
// (ARCHITECTURE.md 11.2).
func (d *managedIslet) resetReference(ctx context.Context, id, reference string) (bool, error) {
	// Publishes the personal images for the islets.
	if _, err := d.stoppedDefinition(ctx, id, diskForChange); err != nil {
		return false, err
	}
	return resetCopy(isletimages.Images, d.ownImages(), reference)
}

func resetCopy(common, own, reference string) (personal bool, err error) {
	switch {
	case isletimages.Has(common, reference):
		return false, nil
	case isletimages.Has(own, reference):
		return true, nil
	}
	return false, errDiskReference
}

// diskReferenceDir gives the images, common or own, under which the disk of
// an islet stands on reference: an image may be kept in both, the same
// bytes, and only the parent its header names tells which one its disk is
// over. That name is compared with where the agent keeps the reference, never
// followed (isletDiskChain).
func diskReferenceDir(common, own, reference, parent string) (string, error) {
	kept := false
	for _, dir := range []string{common, own} {
		if !isletimages.Has(dir, reference) {
			continue
		}
		if parent == filepath.Join(dir, reference, "reference.qcow2") {
			return dir, nil
		}
		kept = true
	}
	if !kept {
		return "", errDiskReference
	}
	return "", errDiskParent
}

// diskParent gives what the header of the disk of the stopped islet id
// names, read by its account, confined, without following it.
func (d *managedIslet) diskParent(ctx context.Context, id string) (string, error) {
	backup, err := d.stoppedDefinition(ctx, id, diskForStart)
	if err != nil {
		return "", err
	}
	if backup.Disk != filepath.Join(agentipc.IsletStorage, d.owner, id, "disk.qcow2") {
		return "", errors.New("unexpected islet disk")
	}
	backup.Action = "backing"
	response, err := callVault(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP, ManagedBackup: backup})
	if err != nil {
		return "", err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return "", fmt.Errorf("disk header: %.300s", response.GetBackupError())
	}
	var header struct {
		Parent string `json:"parent"`
	}
	if err := json.Unmarshal(response.GetBackupReport(), &header); err != nil {
		return "", err
	}
	return header.Parent, nil
}

// personalReference tells whether the disk of the stopped islet id stands on
// the personal copy of its reference rather than the common one: what works
// on that disk, to freeze, export or restore it, names the same file
// as its start.
func (d *managedIslet) personalReference(ctx context.Context, id, reference string) (bool, error) {
	parent, err := d.diskParent(ctx, id)
	if err != nil {
		return false, err
	}
	dir, err := diskReferenceDir(isletimages.Images, d.ownImages(), reference, parent)
	if err != nil {
		return false, fmt.Errorf("%w: %.300q", err, parent)
	}
	return dir != isletimages.Images, nil
}

// ownImages are the personal images of the person of the islet, published
// for their islets.
func (d *managedIslet) ownImages() string {
	return filepath.Join(agentipc.IsletReferences, d.owner, "images")
}

// pinDiskChain writes the files under the disk of the stopped islet id in
// its definition, before each cold start (ARCHITECTURE.md 11.2): libvirt
// would otherwise read them from the header of the disk, which the islet
// writes, and could be led to another file or the network. They come from
// what the agent keeps for the islet, its version, frozen image, former
// version taken back or restored disk alike; a disk whose header names
// another parent does not start.
func (d *managedIslet) pinDiskChain(ctx context.Context, id string, owners *envlist.List) error {
	index := slices.IndexFunc(owners.Entries(), func(e envlist.Entry) bool { return e.ID == id && e.Person == d.owner })
	if index < 0 || owners.Entries()[index].Image == "" {
		return errors.New("the image of the islet is unknown")
	}
	entry := owners.Entries()[index]
	parent, err := d.diskParent(ctx, id)
	if err != nil {
		return err
	}
	chain, err := isletDiskChain(isletimages.Images, d.ownImages(), entry.ReferenceOrImage(), parent)
	if err != nil {
		return fmt.Errorf("%w: %.300q", err, parent)
	}
	raw, err := sysvm.Virsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	definition, changed, err := isletdomain.WithBackingChain(raw, chain)
	if err != nil || !changed {
		return err
	}
	if _, err := sysvm.Virsh(ctx, definition, "define", "--validate", "/dev/stdin"); err != nil {
		return err
	}
	// A libvirt that dropped the chain would read it from the disk again.
	raw, err = sysvm.Virsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	if written, err := isletdomain.BackingChain(raw); err != nil || !slices.Equal(written, chain) {
		return errors.New("libvirt did not keep the disk chain")
	}
	log.Printf("managed islet %s: disk over %d images", id, len(chain))
	return nil
}
