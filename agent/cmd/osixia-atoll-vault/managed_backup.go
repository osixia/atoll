package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/isletimages"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/backups"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/portable"
)

var managedDiskPath = regexp.MustCompile(`^/run/osixia-atoll/islet-storage/[a-z0-9]{1,32}/` + agentipc.IsletIDPattern + `/disk\.qcow2$`)
var managedImagePrint = regexp.MustCompile(`^[a-f0-9]{64}$`)

func runManagedBackup(ctx context.Context, request *vaultv1.ManagedBackup) (*vaultv1.Response, error) {
	if request == nil || request.Uid < 1 || request.Gid < 1 {
		return nil, errors.New("managed backup requires a non-root islet account")
	}
	if request.Action == "prepare" || request.Action == "reset" || request.Action == "switch" {
		if !managedDiskPath.MatchString(request.Disk) || !managedImagePrint.MatchString(request.ReferenceImage) ||
			request.Action != "reset" && request.Capacity <= 0 {
			return nil, errors.New("invalid managed islet disk")
		}
		image, err := isletimages.OpenReference(referenceImages(request), request.ReferenceImage)
		if err != nil {
			return nil, err
		}
		if err := image.Close(); err != nil {
			return nil, err
		}
	}
	lock, err := os.OpenFile(fmt.Sprintf("/run/osixia-atoll/managed-backup-%d.lock", request.Uid),
		os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			break
		} else if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
	var input bytes.Buffer
	if err := frame.Write(&input, request, MaxFrame); err != nil {
		return nil, err
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, binary, "--managed-backup-worker")
	cmd.Dir, cmd.Env, cmd.Stdin = "/", []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}, &input
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig:  syscall.SIGKILL,
		Credential: &syscall.Credential{Uid: request.Uid, Gid: request.Gid, Groups: isletsGroups()},
	}
	workShares.Pass(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var response vaultv1.Response
	readErr := frame.Read(io.LimitReader(out, agentipc.MaxSize+4), &response, agentipc.MaxSize, nil)
	if readErr != nil {
		_ = cmd.Process.Kill()
	}
	if err := errors.Join(readErr, cmd.Wait()); err != nil {
		return nil, err
	}
	return &response, nil
}

func managedBackupWorker() error {
	if os.Geteuid() == 0 {
		return errors.New("a backup worker must never run as root")
	}
	var r vaultv1.ManagedBackup
	if err := frame.Read(os.Stdin, &r, MaxFrame, nil); err != nil {
		return err
	}
	response := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
	report, err := managedBackupDo(&r)
	if err != nil {
		response.Outcome = vaultv1.Outcome_OUTCOME_FAILED
		// The technical error goes to the log of the service (cmd.Stderr).
		response.BackupError = agentipc.Tell("managed "+r.Action, "L’opération sur cet îlot n’a pas pu se terminer. Réessayez.", err).Error()
		if len(response.BackupError) > 4096 {
			response.BackupError = "Cette sauvegarde n’a pas pu être traitée."
		}
	} else {
		response.BackupReport = report
	}
	return frame.Write(os.Stdout, response, agentipc.MaxSize)
}

func managedBackupDo(r *vaultv1.ManagedBackup) ([]byte, error) {
	if uint32(os.Geteuid()) != r.Uid || uint32(os.Getegid()) != r.Gid ||
		!filepath.IsAbs(r.Disk) || filepath.Clean(r.Disk) != r.Disk ||
		(r.Nvram != "" && filepath.Dir(r.Nvram) != filepath.Dir(r.Disk)) ||
		(r.Tpm != "" && filepath.Dir(r.Tpm) != filepath.Dir(r.Disk)) {
		return nil, errors.New("Les fichiers de cet îlot ne sont pas disponibles.")
	}
	s := backups.Store{Disk: r.Disk, NVRAM: r.Nvram, TPM: r.Tpm, Machine: r.Machine}
	limit := timeout
	if copiesDisk(r.Action) {
		limit = agentipc.TransferRequestTime
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if r.Action != "remove" && r.Action != "prepare" && r.Action != "discard-prepared" {
		if resumed, err := resumeReset(r); err != nil || resumed {
			return nil, err
		}
	}
	switch r.Action {
	case "prepare-tpm":
		if !managedDiskPath.MatchString(r.Disk) || r.Tpm != filepath.Join(filepath.Dir(r.Disk), "tpm") {
			return nil, errors.New("invalid managed TPM directory")
		}
		if err := os.Mkdir(r.Tpm, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err := os.Lstat(r.Tpm)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != r.Uid {
			return nil, errors.New("invalid managed TPM state")
		}
		return nil, nil
	case "discard-prepared":
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		err := os.Remove(r.Disk)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return nil, err
	case "prepare":
		if !managedDiskPath.MatchString(r.Disk) || !managedImagePrint.MatchString(r.ReferenceImage) {
			return nil, errors.New("invalid managed islet disk")
		}
		reference := filepath.Join(referenceImages(r), r.ReferenceImage, "reference.qcow2")
		return nil, diskimage.CreateOverlay(ctx, reference, r.Disk, r.Capacity)
	case "reset":
		if !managedDiskPath.MatchString(r.Disk) || !managedImagePrint.MatchString(r.ReferenceImage) {
			return nil, errors.New("invalid managed islet disk")
		}
		return nil, resetDisk(ctx, r, filepath.Join(referenceImages(r), r.ReferenceImage, "reference.qcow2"))
	case "remove":
		// Everything in the directory of the islet is its own: this account
		// empties it, and root only removes the empty directory afterwards.
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		dir := filepath.Dir(r.Disk)
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				return nil, err
			}
		}
		return nil, nil
	case "freeze":
		// The state of the stopped islet over its reference, only what it
		// changed, its internal backups left out (ARCHITECTURE.md 12.11).
		if !managedDiskPath.MatchString(r.Disk) || !managedImagePrint.MatchString(r.ReferenceImage) {
			return nil, errors.New("invalid managed islet disk")
		}
		out := filepath.Join(filepath.Dir(r.Disk), frozenStaging)
		if err := os.Remove(out); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		// The disk is written by the islet: QEMU reads it confined (Landlock,
		// seccomp), seeing only it, the files of its chain and the output.
		reference, parents, err := referenceChain(r)
		if err != nil {
			return nil, err
		}
		tools := diskimage.Tools{}
		capacity, err := tools.InspectLayer(ctx, r.Disk, 1, diskimage.MaxPortableCapacity)
		if err == nil {
			err = tools.Convert(ctx, r.Disk, out, reference, parents, capacity)
		}
		if err != nil {
			_ = os.Remove(out)
			return nil, err
		}
		f, err := os.OpenFile(out, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if err := f.Chmod(0400); err != nil {
			return nil, err
		}
		h := sha256.New()
		size, err := io.Copy(h, f)
		if err != nil {
			return nil, err
		}
		return json.Marshal(struct {
			Print string `json:"print"`
			Size  int64  `json:"size"`
		}{hex.EncodeToString(h.Sum(nil)), size})
	case "switch", "revert":
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		change, err := parseDiskChange(r.Argument, r.Action)
		if err != nil {
			return nil, err
		}
		if r.Action == "switch" && (!managedImagePrint.MatchString(r.ReferenceImage) || r.Capacity <= 0) {
			return nil, errors.New("invalid managed islet disk")
		}
		create := func(next string) error {
			return diskimage.CreateOverlay(ctx, filepath.Join(referenceImages(r), r.ReferenceImage, "reference.qcow2"), next, r.Capacity)
		}
		return nil, changeDisk(r, change, create, nil)
	case "drop-previous":
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		return nil, os.RemoveAll(previousDir(r))
	case "previous-size":
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		var size int64
		err := filepath.WalkDir(previousDir(r), func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				if info, err := d.Info(); err == nil {
					size += info.Size()
				}
			}
			return nil
		})
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil {
			return nil, err
		}
		return json.Marshal(struct {
			Size int64 `json:"size"`
		}{size})
	case "export-stage":
		// The current disk, without its backups, as a layer over its own
		// reference, and its firmware, for an export (ARCHITECTURE.md 8.6),
		// in its own directory, where osixia-atoll-agent reads them.
		stage := portable.ExportStage(r.Argument)
		if stage == "" || !managedDiskPath.MatchString(r.Disk) || !managedImagePrint.MatchString(r.ReferenceImage) {
			return nil, errors.New("invalid managed islet export")
		}
		dir := filepath.Join(filepath.Dir(r.Disk), stage)
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if err := os.Mkdir(dir, 0700); err != nil {
			return nil, err
		}
		reference, parents, err := referenceChain(r)
		if err != nil {
			return nil, err
		}
		tools := diskimage.Tools{}
		capacity, err := tools.InspectLayer(ctx, r.Disk, 1, diskimage.MaxPortableCapacity)
		if err == nil {
			err = tools.Convert(ctx, r.Disk, filepath.Join(dir, "disk.qcow2"), reference, parents, capacity)
		}
		if err == nil {
			err = stageFirmware(r, dir)
		}
		if err != nil {
			_ = os.RemoveAll(dir)
			return nil, err
		}
		return nil, nil
	case "discard-stage":
		stage := portable.ExportStage(r.Argument)
		if stage == "" || !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet export")
		}
		return nil, os.RemoveAll(filepath.Join(filepath.Dir(r.Disk), stage))
	case "discard-frozen":
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		err := os.Remove(filepath.Join(filepath.Dir(r.Disk), frozenStaging))
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return nil, err
	case "backing":
		// The parent the header of the stopped disk names, read confined
		// without following it, for osixia-atoll-agent to compare with the
		// chain it keeps (ARCHITECTURE.md 11.2).
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		parent, err := diskimage.Tools{}.InspectBacking(ctx, r.Disk)
		if err != nil {
			return nil, err
		}
		return json.Marshal(struct {
			Parent string `json:"parent"`
		}{parent})
	case "list":
		points, err := s.List()
		if err != nil {
			return nil, err
		}
		used := int64(0)
		if len(points) != 0 {
			used, _ = s.Used(ctx)
		}
		return json.Marshal(struct {
			Points []backups.Point `json:"points"`
			Used   int64           `json:"used"`
		}{points, used})
	case "recover":
		return nil, s.Recover(ctx)
	case "recover-transient":
		if err := validFirmware(r); err != nil {
			return nil, err
		}
		if err := s.Recover(ctx); err != nil {
			return nil, err
		}
		return nil, discardTransientFirmware(r)
	case "renew-nvram":
		// Its Secure Boot changed (ARCHITECTURE.md 11.1, « Démarrage
		// vérifié des îlots Linux »): libvirt makes its boot variables
		// again from the template of its new firmware at its next start.
		if err := validFirmware(r); err != nil {
			return nil, err
		}
		if r.Nvram == "" {
			return nil, errors.New("invalid managed firmware paths")
		}
		if err := syscall.Unlink(r.Nvram); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, nil
	case "check-nvram":
		// Read under the account of the islet that wrote them
		// (managed_boot_settings.go).
		return checkBootSettings(r)
	case "save":
		if r.Count != 0 {
			_, err := s.CreateAutomatic(ctx, int(r.Count))
			return nil, err
		}
		_, err := s.Create(ctx, r.Argument)
		return nil, err
	case "restore":
		return nil, s.Restore(ctx, r.Argument)
	case "delete":
		return nil, s.Delete(ctx, r.Argument)
	}
	return nil, fmt.Errorf("Action de sauvegarde inconnue.")
}

// referenceImages is where the reference of r is: the common images, or the
// personal ones of the person of its disk, published for their islets.
func referenceImages(r *vaultv1.ManagedBackup) string {
	if !r.PersonalReference {
		return commonImages
	}
	person := filepath.Base(filepath.Dir(filepath.Dir(r.Disk)))
	return filepath.Join(personalReferences, person, "images")
}

// Where the references are, and who keeps them: osixia-atoll-agent, as root,
// while the worker reading them runs as the islet. Tests use their own.
var (
	commonImages       = isletimages.Images
	personalReferences = agentipc.IsletReferences
	referenceOwner     = uint32(0)
)

// frozenStaging is where the account of an islet writes its frozen state,
// before osixia-atoll-agent keeps it as a personal reference.
const frozenStaging = ".frozen.qcow2"

// copiesDisk tells an action that reads or writes a whole disk.
func copiesDisk(action string) bool {
	return action == "freeze" || action == "reset" || action == "export-stage"
}

// referenceChain gives the reference of r, the copy osixia-atoll-agent found
// its disk over, and every file its chain may open: its frozen images, the
// signed image they descend from and those it stands on, as the agent kept
// them (ARCHITECTURE.md 12.9, 12.11). An image kept both for everyone and for
// the person is the same bytes in two files, and the header of the image
// above it, written when it was made, names one or the other: both are given.
func referenceChain(r *vaultv1.ManagedBackup) (string, []string, error) {
	personal := referenceImages(&vaultv1.ManagedBackup{Disk: r.Disk, PersonalReference: true})
	var parents []string
	where := func(first, print string) (string, error) {
		found := ""
		for _, root := range []string{first, personal, commonImages} {
			if !isletimages.HasOf(root, print, referenceOwner) {
				continue
			}
			if found == "" {
				found = filepath.Join(root, print)
			}
			if path := filepath.Join(root, print, "reference.qcow2"); !slices.Contains(parents, path) {
				parents = append(parents, path)
			}
		}
		if found == "" {
			return "", isletimages.ErrChain
		}
		return found, nil
	}
	if !isletimages.HasOf(referenceImages(r), r.ReferenceImage, referenceOwner) {
		return "", nil, isletimages.ErrChain
	}
	dir, err := where(referenceImages(r), r.ReferenceImage)
	if err != nil {
		return "", nil, err
	}
	reference := filepath.Join(dir, "reference.qcow2")
	for range 32 {
		raw, err := isletimages.ReadMetadataOf(filepath.Dir(dir), filepath.Base(dir), isletimages.FrozenFile, 4096, referenceOwner)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", nil, err
		}
		var f struct {
			Parent string `json:"parent"`
		}
		if json.Unmarshal(raw, &f) != nil || !managedImagePrint.MatchString(f.Parent) {
			return "", nil, errors.New("invalid frozen image")
		}
		if dir, err = where(personal, f.Parent); err != nil {
			return "", nil, err
		}
	}
	chain, err := isletimages.ChainOf(filepath.Dir(dir), commonImages, filepath.Base(dir), referenceOwner)
	if err != nil {
		return "", nil, err
	}
	for _, print := range chain {
		if _, err := where(personal, print); err != nil {
			return "", nil, err
		}
	}
	return reference, parents, nil
}

// stageFirmware copies the boot variables and TPM files of r into dir.
func stageFirmware(r *vaultv1.ManagedBackup, dir string) error {
	copyFile := func(from, to string, max int64) error {
		in, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer in.Close()
		info, err := in.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > max {
			return errors.New("firmware state cannot be exported")
		}
		out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(out, in, info.Size())
		return errors.Join(copyErr, out.Sync(), out.Close())
	}
	if r.Nvram != "" {
		if err := copyFile(r.Nvram, filepath.Join(dir, nvramFile), maxNVRAM); err != nil {
			return err
		}
	}
	if r.Tpm == "" {
		return nil
	}
	entries, err := os.ReadDir(r.Tpm)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || len(entries) > maxTPMFiles {
		return errors.New("TPM state cannot be exported")
	}
	if err := os.Mkdir(filepath.Join(dir, "tpm"), 0700); err != nil {
		return err
	}
	for _, e := range entries {
		// The lock of swtpm and its temporary files stay behind.
		if e.Name()[0] == '.' || !e.Type().IsRegular() || !tpmFileName.MatchString(e.Name()) {
			continue
		}
		if err := copyFile(filepath.Join(r.Tpm, e.Name()), filepath.Join(dir, "tpm", e.Name()), maxTPMFile); err != nil {
			return err
		}
	}
	return nil
}

// isletsGroups is the group of the islets, which reaches the personal
// references published for them.
func isletsGroups() []uint32 {
	group, err := user.LookupGroup(agentipc.IsletsGroup)
	if err != nil {
		return nil
	}
	gid, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil {
		return nil
	}
	return []uint32{uint32(gid)}
}

// previousDir is where a renewal keeps the former version of an islet.
func previousDir(r *vaultv1.ManagedBackup) string {
	return filepath.Join(filepath.Dir(r.Disk), "previous")
}

func resetDisk(ctx context.Context, r *vaultv1.ManagedBackup, reference string) error {
	var nonce [16]byte
	rand.Read(nonce[:])
	change := diskChange{ID: hex.EncodeToString(nonce[:]), Kind: "reset"}
	return changeDisk(r, change, func(next string) error {
		s := backups.Store{Disk: r.Disk, NVRAM: r.Nvram, TPM: r.Tpm, Machine: r.Machine}
		capacity, err := s.ResetCapacity(ctx, reference)
		if err != nil {
			return err
		}
		// Reject unreadable point metadata before committing the reset.
		if _, err := s.List(); err != nil {
			return err
		}
		return diskimage.CreateOverlay(ctx, reference, next, capacity)
	}, nil)
}
