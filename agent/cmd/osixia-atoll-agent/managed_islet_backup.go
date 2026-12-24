package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/osixia/atoll/agent/internal/envlist"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"golang.org/x/sys/unix"
)

func (d *managedIslet) backup(ctx context.Context, id, action, argument string, count uint32) ([]byte, error) {
	return d.backupWith(ctx, id, action, argument, count, "", false, 0)
}

// backupWith runs action on the stopped islet; image is the verified common
// reference a reset recreates the disk over.
func (d *managedIslet) backupWith(ctx context.Context, id, action, argument string, count uint32, image string, personal bool, capacity int64) ([]byte, error) {
	backup, err := d.stoppedDefinition(ctx, id, backupDiskUse(action))
	if err != nil {
		return nil, err
	}
	// Only the checked inactive definition can request fresh firmware.
	if action == "recover" && backup.Action == "recover-transient" {
		action = backup.Action
	}
	backup.Action, backup.Argument, backup.Count, backup.ReferenceImage = action, argument, count, image
	backup.PersonalReference, backup.Capacity = personal, capacity
	response, err := callVault(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP, ManagedBackup: backup})
	if err != nil {
		return nil, err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		if message := response.GetBackupError(); message != "" {
			return nil, errors.New(message)
		}
		return nil, errors.New("Cette sauvegarde n’a pas pu être traitée.")
	}
	return response.GetBackupReport(), nil
}

// diskUnready says that the disk of an islet cannot be worked on.
func diskUnready(err error) error {
	return agentipc.Explain("managed islet: disk", "Le disque de cet îlot n’a pas pu être préparé. Réessayez.", err)
}

type managedDiskUse uint8

const (
	diskForChange managedDiskUse = iota
	diskForInspection
	diskForStart
)

func backupDiskUse(action string) managedDiskUse {
	switch action {
	case "list", "previous-size":
		return diskForInspection
	case "recover", "renew-nvram", "check-nvram":
		return diskForStart
	default:
		return diskForChange
	}
}

// stoppedDefinition checks the islet is off (unless inspecting), its TPM
// emulator stopped and in its definition (withTPM), publishes its storage
// and gives the files of its definition, its boot variables its own
// account's.
func (d *managedIslet) stoppedDefinition(ctx context.Context, id string, use managedDiskUse) (*vaultv1.ManagedBackup, error) {
	virsh, err := managedDomain(ctx, id, d.uuid)
	if err != nil {
		return nil, err
	}
	if use != diskForInspection {
		state, err := readPilotIsletState(ctx, virsh)
		if err != nil {
			return nil, err
		}
		if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
			return nil, errors.New("L’îlot doit être éteint avant de continuer.")
		}
		// Libvirt lists the domains it keeps a saved state of: this one
		// must not be among them.
		saved, err := isletVirsh(ctx, nil, "list", "--all", "--with-managed-save", "--uuid")
		if err != nil {
			return nil, err
		}
		if hasLine(saved, d.uuid) {
			return nil, errors.New("Ouvrez puis éteignez cet îlot avant de le sauvegarder ou de le restaurer.")
		}
		// The emulator ends with QEMU; its state is touched only once
		// it is confirmed stopped (ARCHITECTURE.md 11.1).
		if err := stopUnits(tpmUnit(d.uuid)); err != nil {
			return nil, err
		}
	}
	out, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return nil, err
	}
	if use != diskForInspection {
		if out, err = d.withTPM(ctx, id, out, isletVirsh); err != nil {
			return nil, diskUnready(err)
		}
	}
	backup, err := managedDiskDefinition(out, id, d.uuid, d.display.hypervisorUID, use)
	if err != nil {
		return nil, err
	}
	if err := d.publishDiskStorage(ctx, id, backup); err != nil {
		return nil, err
	}
	if use != diskForInspection {
		if err := ownNVRAM(backup); err != nil {
			return nil, diskUnready(err)
		}
	}
	return backup, nil
}

// ownNVRAM gives the stopped islet's account its boot variables, which
// libvirt may have made, or given back, as another account: its backups,
// copies and exports read them as that account. The file is opened beneath
// the islet's directory without following any link, then changed by its
// descriptor; one other than a regular file with one link is refused.
func ownNVRAM(b *vaultv1.ManagedBackup) error {
	if b.Nvram == "" || !strings.HasPrefix(b.Nvram, agentipc.IsletStorage+"/") {
		return nil
	}
	dir, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(b.Nvram), &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat2(dir, filepath.Base(b.Nvram), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return errors.New("unexpected boot variables")
	}
	if st.Uid == b.Uid && st.Gid == b.Gid && st.Mode&0777 == 0600 {
		return nil
	}
	// Through root: the agent has not CAP_FOWNER, to change the mode of a
	// file another account owns.
	if st.Uid != 0 {
		if err := unix.Fchown(fd, 0, -1); err != nil {
			return err
		}
	}
	if err := unix.Fchmod(fd, 0600); err != nil {
		return err
	}
	return unix.Fchown(fd, int(b.Uid), int(b.Gid))
}

// A domain stays defined across a reboot, but its mount in /run does not.
// Reestablish it from the current person's space before the backup worker
// opens its files or cold-start recovery allows QEMU to open them.
func (d *managedIslet) publishDiskStorage(ctx context.Context, id string, backup *vaultv1.ManagedBackup) error {
	root := agentipc.IsletStorage + "/"
	if !strings.HasPrefix(backup.Disk, root) {
		return nil
	}
	dir := filepath.Join(agentipc.IsletStorage, d.owner, id)
	if backup.Disk != filepath.Join(dir, "disk.qcow2") ||
		(backup.Nvram != "" && backup.Nvram != filepath.Join(dir, "uefi-vars.fd")) ||
		(backup.Tpm != "" && backup.Tpm != filepath.Join(dir, "tpm")) {
		return errors.New("Les fichiers de cet îlot sont hors de son espace privé.")
	}
	response, err := callVault(ctx, &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE,
		Uid:       d.display.sessionUID, Person: d.owner,
		ManagedStorage: &vaultv1.ManagedStorage{Id: id, Uid: backup.Uid, Gid: backup.Gid},
	})
	if err != nil {
		return err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New("Le stockage privé de cet îlot est indisponible.")
	}
	// A disk over a personal reference reaches it through this publication,
	// which a reboot or the closing of the vault ended.
	response, err = callVault(ctx, &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES,
		Uid:       d.display.sessionUID, Person: d.owner,
	})
	if err != nil {
		return err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New("Les images personnelles de cet îlot sont indisponibles.")
	}
	return nil
}

func managedDiskDefinition(raw []byte, id, uuid string, expectedUID uint32, use managedDiskUse) (*vaultv1.ManagedBackup, error) {
	var definition struct {
		Disks []struct {
			Type   string `xml:"type,attr"`
			Device string `xml:"device,attr"`
			Driver struct {
				Format string `xml:"type,attr"`
			} `xml:"driver"`
			Source struct {
				File string `xml:"file,attr"`
			} `xml:"source"`
			Transient []struct{} `xml:"transient"`
			Readonly  []struct{} `xml:"readonly"`
		} `xml:"devices>disk"`
		Loader string `xml:"os>loader"`
		NVRAM  string `xml:"os>nvram"`
		TPMs   []struct {
			Backend struct {
				Type   string `xml:"type,attr"`
				Source struct {
					Path string `xml:"path,attr"`
				} `xml:"source"`
			} `xml:"backend"`
		} `xml:"devices>tpm"`
		Labels []struct {
			Model string `xml:"model,attr"`
			Type  string `xml:"type,attr"`
			Value string `xml:"label"`
		} `xml:"seclabel"`
	}
	if err := xml.Unmarshal(raw, &definition); err != nil {
		return nil, diskUnready(err)
	}
	if len(definition.Disks) != 1 || len(definition.TPMs) > 1 {
		return nil, errors.New("La sauvegarde de cet îlot n’est pas disponible.")
	}
	disk := definition.Disks[0]
	// A transient disk still needs its storage published before libvirt
	// creates the temporary overlay. It cannot be backed up.
	if len(disk.Transient) > 1 || (len(disk.Transient) == 1 && use != diskForStart) {
		return nil, errors.New("La sauvegarde de ce disque n’est pas disponible.")
	}
	if disk.Type != "file" || disk.Device != "disk" || disk.Driver.Format != "qcow2" ||
		len(disk.Readonly) != 0 || !filepath.IsAbs(disk.Source.File) {
		return nil, errors.New("La sauvegarde de ce disque n’est pas disponible.")
	}
	tpm := ""
	if len(definition.TPMs) != 0 {
		backend := definition.TPMs[0].Backend
		switch backend.Type {
		case "emulator":
			tpm = backend.Source.Path
		case "external":
			if backend.Source.Path != agentipc.ManagedTPMSocket(id) || !strings.HasPrefix(disk.Source.File, agentipc.IsletStorage+"/") {
				return nil, errors.New("L’état de la puce de sécurité de cet îlot est indisponible.")
			}
			tpm = filepath.Join(filepath.Dir(disk.Source.File), "tpm")
		default:
			return nil, errors.New("Cette puce de sécurité ne peut pas être sauvegardée.")
		}
		if tpm == "" {
			return nil, errors.New("L’état de la puce de sécurité de cet îlot est indisponible.")
		}
	}
	for _, label := range definition.Labels {
		if label.Model != "dac" || label.Type != "static" {
			continue
		}
		user, group, _ := strings.Cut(label.Value, ":")
		uid, uidErr := strconv.ParseUint(strings.TrimPrefix(user, "+"), 10, 32)
		gid, gidErr := strconv.ParseUint(strings.TrimPrefix(group, "+"), 10, 32)
		if uidErr == nil && gidErr == nil && uid != 0 && gid != 0 && uint32(uid) == expectedUID {
			b := &vaultv1.ManagedBackup{
				Disk: disk.Source.File, Nvram: strings.TrimSpace(definition.NVRAM), Tpm: tpm,
				Machine: uuid + ":" + definition.Loader, Uid: uint32(uid), Gid: uint32(gid),
			}
			if len(disk.Transient) == 1 {
				if b.Nvram != filepath.Join(filepath.Dir(b.Disk), "uefi-vars.fd") {
					return nil, errors.New("Les réglages de démarrage de cet îlot ne peuvent pas être renouvelés.")
				}
				b.Action = "recover-transient"
			}
			return b, nil
		}
	}
	return nil, errors.New("Le compte de cet îlot a changé.")
}

const backupDenied = "Cet îlot ne permet pas les sauvegardes."

// Manual and automatic saves use the same action. Neither the name of
// the point nor its retention count can grant the manifest permission.
func managedBackupAllowed(owners *envlist.List, d *managedIslet, req *agentv1.Request) bool {
	switch req.Action {
	case agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE:
		return managedBackupPermission(owners, d, req.Environment)
	}
	return true
}

func managedBackupPermission(owners *envlist.List, d *managedIslet, id string) bool {
	return slices.ContainsFunc(owners.Entries(), func(e envlist.Entry) bool {
		return e.AllowsBackups() && e.ID == id && e.Person == d.owner &&
			(e.DomainUUID == d.uuid || e.DomainUUID == "" && !d.ready.Load())
	})
}

func isManagedBackupAction(action agentv1.Action) bool {
	switch action {
	case agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE,
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE:
		return true
	}
	return false
}

func (d *managedIslet) backupRequest(ctx context.Context, req *agentv1.Request, owners *envlist.List) *agentv1.Response {
	action := map[agentv1.Action]string{
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST:    "list",
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE:    "save",
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE: "restore",
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE:  "delete",
	}[req.Action]
	ctx, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
	defer cancel()
	report, err := d.backup(ctx, req.Environment, action, req.Id, req.ManagedBackupCount)
	if err != nil {
		return &agentv1.Response{Error: err.Error()}
	}
	response := &agentv1.Response{ManagedBackups: report}
	if req.Action == agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST {
		response.ManagedBackupAllowed = managedBackupPermission(owners, d, req.Environment)
	}
	return response
}

// previousSize is the room the former version kept by a renewal takes, 0
// when it cannot be read.
func (d *managedIslet) previousSize(ctx context.Context, id string) int64 {
	ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	report, err := d.backupWith(ctx, id, "previous-size", "", 0, "", false, 0)
	if err != nil {
		return 0
	}
	var r struct {
		Size int64 `json:"size"`
	}
	if json.Unmarshal(report, &r) != nil || r.Size < 0 {
		return 0
	}
	return r.Size
}
