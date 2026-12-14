package main

import (
	"bytes"
	"context"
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

var managedDiskPath = regexp.MustCompile(`^/run/osixia-atoll/islet-storage/[a-z0-9]{1,32}/islet-[1-9][0-9]{0,2}/disk\.qcow2$`)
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
		response.BackupError = err.Error()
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
		return nil, s.ResetToReference(ctx, filepath.Join(referenceImages(r), r.ReferenceImage, "reference.qcow2"))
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
		reference := filepath.Join(referenceImages(r), r.ReferenceImage, "reference.qcow2")
		cmd := exec.CommandContext(ctx, "/usr/bin/prlimit", "--as="+strconv.Itoa(4<<30), "--cpu=3600", "--nofile=64", "--core=0",
			"/usr/bin/qemu-img", "convert", "-q", "-f", "qcow2", "-O", "qcow2", "-B", reference, "-F", "qcow2", r.Disk, out)
		cmd.Env, cmd.Dir = []string{"LC_ALL=C"}, "/"
		// Killed with this worker: it never outlives it on the disk.
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		if b, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(out)
			return nil, fmt.Errorf("%w: %.300s", err, b)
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
	case "switch":
		// A new disk over the new version, beside the former, which it
		// replaces at once; then boot variables and TPM start again
		// (ARCHITECTURE.md 11.2.1, 11.2.2): libvirt makes new variables from
		// the firmware template, swtpm a new TPM.
		if !managedDiskPath.MatchString(r.Disk) || !managedImagePrint.MatchString(r.ReferenceImage) || r.Capacity <= 0 {
			return nil, errors.New("invalid managed islet disk")
		}
		next := r.Disk + ".next"
		if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		reference := filepath.Join(referenceImages(r), r.ReferenceImage, "reference.qcow2")
		if err := diskimage.CreateOverlay(ctx, reference, next, r.Capacity); err != nil {
			return nil, err
		}
		// A renewal that keeps the former version moves the disk, with its
		// backups, its boot variables and its TPM aside first
		// (ARCHITECTURE.md 12.9, « Îlot utilisé »).
		if r.Argument == "keep" {
			if err := keepPrevious(r); err != nil {
				_ = os.Remove(next)
				return nil, err
			}
		}
		if err := os.Rename(next, r.Disk); err != nil {
			_ = os.Remove(next)
			return nil, err
		}
		for _, state := range []string{r.Nvram, r.Tpm} {
			if state != "" {
				if err := os.RemoveAll(state); err != nil {
					return nil, err
				}
			}
		}
		return nil, nil
	case "revert":
		if !managedDiskPath.MatchString(r.Disk) {
			return nil, errors.New("invalid managed islet disk")
		}
		return nil, revertPrevious(r)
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
		return isletimages.Images
	}
	person := filepath.Base(filepath.Dir(filepath.Dir(r.Disk)))
	return filepath.Join(agentipc.IsletReferences, person, "images")
}

// frozenStaging is where the account of an islet writes its frozen state,
// before osixia-atoll-agent keeps it as a personal reference.
const frozenStaging = ".frozen.qcow2"

// copiesDisk tells an action that reads or writes a whole disk.
func copiesDisk(action string) bool {
	return action == "freeze" || action == "reset" || action == "export-stage"
}

// referenceChain gives the reference of r and every file under it: its
// frozen images, the signed image they descend from and those it stands on,
// as the agent kept them (ARCHITECTURE.md 12.9, 12.11).
func referenceChain(r *vaultv1.ManagedBackup) (string, []string, error) {
	personal := filepath.Dir(referenceImages(&vaultv1.ManagedBackup{Disk: r.Disk, PersonalReference: true}))
	where := func(kind, print string) string {
		if path := filepath.Join(personal, kind, print); isletimages.Has(filepath.Join(personal, kind), print) {
			return path
		}
		return filepath.Join(isletimages.Images, print)
	}
	dir := where("images", r.ReferenceImage)
	reference := filepath.Join(dir, "reference.qcow2")
	parents := []string{reference}
	for range 32 {
		raw, err := os.ReadFile(filepath.Join(dir, isletimages.FrozenFile))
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
		dir = where("images", f.Parent)
		parents = append(parents, filepath.Join(dir, "reference.qcow2"))
	}
	chain, err := isletimages.Chain(filepath.Dir(dir), isletimages.Images, filepath.Base(dir))
	if err != nil {
		return "", nil, err
	}
	for _, print := range chain {
		parents = append(parents, filepath.Join(where("images", print), "reference.qcow2"))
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

// keepPrevious moves the disk, the boot variables and the TPM of the
// stopped islet into its previous folder, the former one replaced: built
// beside, then put in place at once.
func keepPrevious(r *vaultv1.ManagedBackup) error {
	previous := previousDir(r)
	building := previous + ".next"
	if err := os.RemoveAll(building); err != nil {
		return err
	}
	if err := os.Mkdir(building, 0o700); err != nil {
		return err
	}
	moves := [][2]string{{r.Disk, filepath.Join(building, filepath.Base(r.Disk))}}
	if r.Nvram != "" {
		moves = append(moves, [2]string{r.Nvram, filepath.Join(building, filepath.Base(r.Nvram))})
	}
	if r.Tpm != "" {
		moves = append(moves, [2]string{r.Tpm, filepath.Join(building, filepath.Base(r.Tpm))})
	}
	for i, m := range moves {
		if err := os.Rename(m[0], m[1]); err != nil && !(i > 0 && errors.Is(err, os.ErrNotExist)) {
			// Put back what moved, the islet unchanged.
			for _, back := range moves[:i] {
				_ = os.Rename(back[1], back[0])
			}
			_ = os.RemoveAll(building)
			return err
		}
	}
	if err := os.RemoveAll(previous); err != nil {
		return err
	}
	return os.Rename(building, previous)
}

// revertPrevious puts back the former version kept: its disk replaces the
// current one, its boot variables and TPM those of now, then the folder goes.
func revertPrevious(r *vaultv1.ManagedBackup) error {
	previous := previousDir(r)
	disk := filepath.Join(previous, filepath.Base(r.Disk))
	if info, err := os.Lstat(disk); err != nil || !info.Mode().IsRegular() {
		return errors.New("Aucune ancienne version de cet îlot n’est gardée.")
	}
	// The disk first: the islet is the former one from here on; boot
	// variables and TPM follow, never those of now over the former disk.
	if err := os.Rename(disk, r.Disk); err != nil {
		return err
	}
	for _, state := range []string{r.Nvram, r.Tpm} {
		if state == "" {
			continue
		}
		if err := os.RemoveAll(state); err != nil {
			return err
		}
		kept := filepath.Join(previous, filepath.Base(state))
		if err := os.Rename(kept, state); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.RemoveAll(previous)
}
