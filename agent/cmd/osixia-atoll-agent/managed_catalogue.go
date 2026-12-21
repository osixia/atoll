package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/sysvm"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/isletfile"
)

const managedRenderNode = "/dev/dri/renderD128"

// defineManagedCatalogueIslet prepares storage and defines a new system domain.
// The caller must serialize this with removal and hold the reservation for the
// verified catalogue manifest until the definition is registered.
// images is where the agent keeps the reference of the islet: the common
// images, or the personal ones of its person (islets.referenceDirectory).
// reference is the print of the image the disk stands on, in referenceImages:
// entry.Image, or a frozen image of the person above it.
func defineManagedCatalogueIslet(ctx context.Context, entry envlist.Entry, keys []isletfile.Key, sessionUID uint32, images, reference, referenceImages string, revocations func() []string) (uuid string, err error) {
	if entry.Index < 0 || entry.Index >= envlist.HostIndex {
		return "", errors.New("invalid managed islet index")
	}
	uid := uint32(isletUIDBase + entry.Index)
	gid := uid
	if sessionUID == 0 || uid == sessionUID {
		return "", errors.New("invalid dedicated islet credentials")
	}
	if err := checkManagedLibvirtAccess(int(sessionUID)); err != nil {
		return "", err
	}
	if !managedIsletID.MatchString(entry.ID) || !entry.Islet || !entry.Fresh {
		return "", errors.New("invalid catalogue reservation")
	}
	personal := images != isletimages.Images
	raw, err := isletimages.ReadMetadata(images, entry.Image, "manifest.json", 64<<10)
	if err != nil {
		return "", err
	}
	// A personal image may come from a file without signature; one the agent
	// verified when it added the islet must still verify.
	signature, err := isletimages.ReadMetadata(images, entry.Image, "manifest.sig", 4096)
	if errors.Is(err, os.ErrNotExist) && personal && entry.Publisher == "" {
		signature, err = nil, nil
	}
	if err != nil {
		return "", err
	}
	m, verified, err := isletfile.VerifyManifest(raw, signature, keys)
	signed := entry.Publisher != ""
	if err != nil || verified != signed || signed && (m.Publisher == nil || entry.Publisher != m.Publisher.ID ||
		entry.PublisherIslet != m.Publisher.Islet || entry.Version != m.Version) ||
		!signed && !personal || entry.Backups && !m.Wishes.Backups ||
		entry.Image != m.Disk.SHA256 || m.Architecture != entry.Arch() ||
		(m.From == nil && entry.Parent != "") || (m.From != nil && m.From.SHA256 != entry.Parent) {
		return "", errors.New("the image does not match the islet reservation")
	}
	if err := manifestRunsHere(m); err != nil {
		return "", err
	}
	name := agentipc.EnvironmentDomain(entry.ID)
	names, err := sysvm.Virsh(ctx, nil, "list", "--all", "--name")
	if err != nil {
		return "", err
	}
	if slices.Contains(strings.Split(string(names), "\n"), name) {
		return "", errors.New("system-libvirt domain already exists")
	}
	disk := filepath.Join(agentipc.IsletStorage, entry.Person, entry.ID, "disk.qcow2")
	// Generate a UUID with the standard version and variant bits.
	var random [16]byte
	rand.Read(random[:])
	random[6] = random[6]&0x0f | 0x40
	random[8] = random[8]&0x3f | 0x80
	domainUUID := fmt.Sprintf("%x-%x-%x-%x-%x", random[:4], random[4:6], random[6:8], random[8:10], random[10:])
	mac := fmt.Sprintf("52:54:00:%02x:%02x:%02x", random[0], random[1], random[2])
	var memory syscall.Sysinfo_t
	if err := syscall.Sysinfo(&memory); err != nil {
		return "", err
	}
	// The memory kept for the computer stays free (ARCHITECTURE.md 11.1.1).
	memoryMiB := int(uint64(memory.Totalram)*uint64(memory.Unit)>>20) - reserveMiB()
	if memoryMiB < 256 {
		return "", errors.New("Cet ordinateur n’a pas assez de mémoire pour cet îlot.")
	}
	domain := isletdomain.Domain{
		Architecture: m.Architecture, Runtime: agentipc.ManagedAudioRuntime(entry.ID), UUID: domainUUID, ID: entry.ID, Name: m.Name, Disk: disk,
		NVRAM: filepath.Join(filepath.Dir(disk), "uefi-vars.fd"), TAP: vpn.Tap(entry.Index), MAC: mac,
		GuestAgent: agentipc.ManagedGuestAgentSocket(entry.ID), Files: agentipc.ManagedFilesSocket(entry.ID),
		UID: int(uid), GID: int(gid), PrivateDisk: true, Cache: "none", Transient: m.Wishes.Ephemeral,
		MemoryMiB: min(m.Wishes.MemoryMiB, memoryMiB), CPUs: min(m.Wishes.CPUs, runtime.NumCPU()), Screens: m.Wishes.Screens,
		// Linux and Windows alike (ARCHITECTURE.md 11.1): its swtpm, started
		// under its identity at each cold start (managed_tpm.go).
		TPMSocket: agentipc.ManagedTPMSocket(entry.ID),
	}
	// The account is in the render group (ARCHITECTURE.md 11.1), libvirt
	// labelling only the copy of the node in the private /dev of the QEMU.
	if managedRender3D(m, renderNodePresent()) {
		domain.Render3D, domain.Render = true, managedRenderNode
	}
	definition, err := domain.Definition(m.System)
	if err != nil {
		return "", err
	}
	storage := &vaultv1.ManagedStorage{Id: entry.ID, Uid: uid, Gid: gid}
	ask := func(ctx context.Context, op vaultv1.Operation, backup *vaultv1.ManagedBackup) error {
		r, err := callVault(ctx, &vaultv1.Request{Operation: op, Uid: sessionUID, Person: entry.Person, ManagedStorage: storage, ManagedBackup: backup})
		if err != nil {
			return err
		}
		if r.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
			return errors.New("Le stockage de cet îlot n’a pas pu être préparé.")
		}
		return nil
	}
	if err := prepareIsletIdentity(ctx, int(uid)); err != nil {
		return "", err
	}
	if err := ask(ctx, vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE, nil); err != nil {
		return "", err
	}
	personal = referenceImages != isletimages.Images
	if personal {
		if err := ask(ctx, vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES, nil); err != nil {
			return "", err
		}
	}
	retain := false
	diskCreated := false
	defer func() {
		if retain {
			return
		}
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
		defer stop()
		if diskCreated {
			err = errors.Join(err, ask(cleanup, vaultv1.Operation_OPERATION_MANAGED_BACKUP, &vaultv1.ManagedBackup{
				Action: "discard-prepared", Disk: disk, Uid: uid, Gid: gid,
			}))
		}
		err = errors.Join(err, ask(cleanup, vaultv1.Operation_OPERATION_UNPUBLISH_ISLET_STORAGE, nil))
	}()
	if err := ask(ctx, vaultv1.Operation_OPERATION_MANAGED_BACKUP, &vaultv1.ManagedBackup{
		Action: "prepare", Disk: disk, Uid: uid, Gid: gid, ReferenceImage: reference, Capacity: m.Disk.Capacity,
		PersonalReference: personal,
	}); err != nil {
		return "", err
	}
	diskCreated = true
	if err := checkNewInstance(images, entry.Image, referenceImages, reference, revocations()); err != nil {
		return "", err
	}
	if _, err := sysvm.Virsh(ctx, []byte(definition), "define", "--validate", "/dev/stdin"); err != nil {
		// The command may have completed on the server before its client was
		// interrupted. Retain the mount if libvirt did persist this UUID.
		check, stop := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
		defer stop()
		actual, checkErr := sysvm.Virsh(check, nil, "domuuid", name)
		if checkErr == nil && strings.TrimSpace(string(actual)) == domainUUID {
			retain = true
			return domainUUID, nil
		}
		// A failed lookup cannot distinguish a missing domain from a
		// disconnected hypervisor. Delete only after proving absence.
		names, listErr := sysvm.Virsh(check, nil, "list", "--all", "--name")
		retain = listErr != nil || slices.Contains(strings.Split(string(names), "\n"), name)
		return "", err
	}
	retain = true
	return domainUUID, nil
}

// managedRender3D tells whether an islet gets 3D: only a Linux one whose
// verified manifest wishes it (ARCHITECTURE.md 11.3), on a computer with a
// render node, without which its QEMU could not start.
func managedRender3D(m isletfile.Manifest, renderNode bool) bool {
	return m.Wishes.Graphics3D && m.System == "linux" && m.Architecture == "amd64" && renderNode
}

// Check at reservation completion and again immediately before definition:
// trust may change while the new overlay is being created.
func checkNewInstance(images, image, references, reference string, revoked []string) error {
	if reference != image {
		if err := frozenLineage(references, reference, image, revoked); err != nil {
			return err
		}
	}
	return isletimages.CheckRevocations(images, isletimages.Images, image, revoked)
}

// frozenLineage checks that the frozen image print descends from ancestor,
// through the frozen images the agent kept in dir (ARCHITECTURE.md 12.11).
func frozenLineage(dir, print, ancestor string, revoked []string) error {
	for range 16 {
		if err := isletimages.CheckSigner(dir, print, revoked); err != nil {
			return err
		}
		raw, err := isletimages.ReadMetadata(dir, print, isletimages.FrozenFile, 4096)
		if err != nil {
			return err
		}
		var f struct {
			Parent string `json:"parent"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		if f.Parent == ancestor {
			return nil
		}
		if !isletimages.Has(dir, f.Parent) {
			return errors.New("the frozen image does not descend from the image of the islet")
		}
		print = f.Parent
	}
	return errors.New("too many frozen images")
}
