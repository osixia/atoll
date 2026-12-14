package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/frame"
	"golang.org/x/sys/unix"
)

// The firmware state of an islet: its boot variables and the files of its
// virtual TPM, small and few. The copy streams them from a process of the
// source islet's account to one of the target's; root never reads them.
const (
	nvramFile      = "uefi-vars.fd"
	maxNVRAM       = 8 << 20
	maxTPMFile     = 1 << 20
	maxTPMFiles    = 16
	maxFirmwareAll = maxNVRAM + maxTPMFiles*maxTPMFile
)

var tpmFileName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func validFirmware(r *vaultv1.ManagedBackup) error {
	if r == nil || r.Uid < 1 || r.Gid < 1 || !managedDiskPath.MatchString(r.Disk) {
		return errors.New("invalid managed islet")
	}
	dir := filepath.Dir(r.Disk)
	if r.Nvram != "" && r.Nvram != filepath.Join(dir, nvramFile) || r.Tpm != "" && r.Tpm != filepath.Join(dir, "tpm") {
		return errors.New("invalid managed firmware paths")
	}
	return nil
}

func runFirmwareCopy(ctx context.Context, source, target *vaultv1.ManagedBackup) (*vaultv1.Response, error) {
	if err := errors.Join(validFirmware(source), validFirmware(target)); err != nil {
		return nil, err
	}
	if source.Uid == target.Uid || (source.Tpm == "") != (target.Tpm == "") || (source.Nvram == "") != (target.Nvram == "") {
		return nil, errors.New("the two islets do not have the same firmware")
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	worker := func(flag string, r *vaultv1.ManagedBackup) (*exec.Cmd, *bytes.Buffer, error) {
		var input bytes.Buffer
		if err := frame.Write(&input, r, MaxFrame); err != nil {
			return nil, nil, err
		}
		cmd := exec.CommandContext(ctx, binary, flag)
		cmd.Dir, cmd.Env = "/", []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Credential: &syscall.Credential{Uid: r.Uid, Gid: r.Gid}}
		cmd.Stderr = os.Stderr
		workShares.Pass(cmd)
		return cmd, &input, nil
	}
	export, exportInput, err := worker("--managed-firmware-export", source)
	if err != nil {
		return nil, err
	}
	export.Stdin = exportInput
	stream, err := export.StdoutPipe()
	if err != nil {
		return nil, err
	}
	imp, importInput, err := worker("--managed-firmware-import", target)
	if err != nil {
		return nil, err
	}
	// The target reads its request, then the archive, bounded.
	imp.Stdin = io.MultiReader(importInput, io.LimitReader(stream, maxFirmwareAll+64<<10))
	out, err := imp.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := export.Start(); err != nil {
		return nil, err
	}
	if err := imp.Start(); err != nil {
		_ = export.Process.Kill()
		_ = export.Wait()
		return nil, err
	}
	var response vaultv1.Response
	readErr := frame.Read(io.LimitReader(out, agentipc.MaxSize+4), &response, agentipc.MaxSize, nil)
	if readErr != nil {
		_ = imp.Process.Kill()
	}
	importErr := imp.Wait()
	if importErr != nil || readErr != nil {
		_ = export.Process.Kill()
	}
	if err := errors.Join(readErr, importErr, export.Wait()); err != nil {
		return nil, err
	}
	return &response, nil
}

// firmwareExport writes the firmware state of its own islet as an archive.
func firmwareExport() error {
	r, err := firmwareRequest()
	if err != nil {
		return err
	}
	w := tar.NewWriter(os.Stdout)
	add := func(name, path string, max int64) error {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > max {
			return fmt.Errorf("%s cannot be copied", name)
		}
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: info.Size(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err = io.CopyN(w, f, info.Size())
		return err
	}
	if r.Nvram != "" {
		if err := add(nvramFile, r.Nvram, maxNVRAM); err != nil {
			return err
		}
	}
	if r.Tpm != "" {
		entries, err := os.ReadDir(r.Tpm)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if len(entries) > maxTPMFiles {
			return errors.New("too many TPM files")
		}
		for _, entry := range entries {
			if !tpmFileName.MatchString(entry.Name()) {
				return errors.New("unexpected TPM file")
			}
			if err := add("tpm/"+entry.Name(), filepath.Join(r.Tpm, entry.Name()), maxTPMFile); err != nil {
				return err
			}
		}
	}
	return w.Close()
}

// firmwareImport replaces the firmware state of its own islet by the
// archive, read strictly: known names, regular files, bounded sizes.
func firmwareImport() error {
	r, err := firmwareRequest()
	response := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
	if err == nil {
		err = readFirmware(r, os.Stdin)
	}
	if err != nil {
		response.Outcome = vaultv1.Outcome_OUTCOME_FAILED
		response.BackupError = "L’état de démarrage de cet îlot n’a pas pu être copié."
		fmt.Fprintln(os.Stderr, err)
	}
	return frame.Write(os.Stdout, response, agentipc.MaxSize)
}

func readFirmware(r *vaultv1.ManagedBackup, in io.Reader) error {
	return readIsletState(context.Background(), r, in, false)
}

// readIsletState reads the archive into a staging directory of the islet,
// then puts its files in place; withDisk, the archive also has the disk,
// set over the islet's own reference before it replaces the former.
func readIsletState(ctx context.Context, r *vaultv1.ManagedBackup, in io.Reader, withDisk bool) error {
	dir := filepath.Dir(r.Disk)
	staging := filepath.Join(dir, ".firmware")
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	if err := os.Mkdir(staging, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if r.Tpm != "" {
		if err := os.Mkdir(filepath.Join(staging, "tpm"), 0700); err != nil {
			return err
		}
	}
	tr := tar.NewReader(in)
	nvram, files, disk := false, 0, false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		max := int64(maxTPMFile)
		switch {
		case h.Name == nvramFile && r.Nvram != "" && !nvram:
			nvram, max = true, maxNVRAM
		case h.Name == "disk.qcow2" && withDisk && !disk:
			disk, max = true, diskimage.MaxPortableCapacity+(1<<30)
		case r.Tpm != "" && len(h.Name) > 4 && h.Name[:4] == "tpm/" && tpmFileName.MatchString(h.Name[4:]) && files < maxTPMFiles:
			files++
		default:
			return fmt.Errorf("unexpected firmware entry %q", h.Name)
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > max {
			return fmt.Errorf("invalid firmware entry %q", h.Name)
		}
		f, err := os.OpenFile(filepath.Join(staging, h.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(f, tr, h.Size)
		if err := errors.Join(copyErr, f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	if withDisk {
		if !disk {
			return errors.New("the disk is missing")
		}
		staged := filepath.Join(staging, "disk.qcow2")
		reference, _, err := referenceChain(r)
		if err != nil {
			return err
		}
		if _, err := (diskimage.Tools{}).Rebase(ctx, staged, reference, 1); err != nil {
			return err
		}
		if err := os.Rename(staged, r.Disk); err != nil {
			return err
		}
	} else if r.Nvram != "" && !nvram {
		return errors.New("the boot variables are missing")
	}
	if nvram {
		if err := os.Rename(filepath.Join(staging, nvramFile), r.Nvram); err != nil {
			return err
		}
	}
	if r.Tpm != "" {
		old := filepath.Join(dir, ".tpm-replaced")
		if err := os.RemoveAll(old); err != nil {
			return err
		}
		if err := os.Rename(r.Tpm, old); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(filepath.Join(staging, "tpm"), r.Tpm); err != nil {
			return err
		}
		if err := os.RemoveAll(old); err != nil {
			return err
		}
	}
	return nil
}

func firmwareRequest() (*vaultv1.ManagedBackup, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("a firmware worker must never run as root")
	}
	var r vaultv1.ManagedBackup
	if err := frame.Read(os.Stdin, &r, MaxFrame, nil); err != nil {
		return nil, err
	}
	if err := validFirmware(&r); err != nil {
		return nil, err
	}
	if uint32(os.Geteuid()) != r.Uid || uint32(os.Getegid()) != r.Gid {
		return nil, errors.New("the worker does not run as its islet")
	}
	return &r, nil
}

var restoreWork = regexp.MustCompile(`^\.portable-[0-9]{1,20}$`)

// runRestore gives the managed islet of target the disk and firmware the
// interface left in islets/work of the person's space: read here as files of
// the session account (regular, a single link, no symbolic link on the way),
// streamed to a process of the islet's account that writes them.
func runRestore(ctx context.Context, request *vaultv1.Request) (*vaultv1.Response, error) {
	target := request.GetManagedBackup()
	if err := validFirmware(target); err != nil {
		return nil, err
	}
	if !managedImagePrint.MatchString(target.ReferenceImage) || !restoreWork.MatchString(request.WorkIslet) || request.Uid < 1 || request.Uid == target.Uid {
		return nil, errors.New("invalid restore")
	}
	person := filepath.Base(filepath.Dir(filepath.Dir(target.Disk)))
	if request.Person != person || request.Space != filepath.Join(agentipc.Spaces, person) &&
		request.Space != filepath.Join(agentipc.People, strconv.FormatUint(uint64(request.Uid), 10), person) {
		return nil, errors.New("invalid space")
	}
	how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV}
	// The vault is mounted on the space: reaching it crosses that mount,
	// through directories of root alone; inside, no mount is crossed.
	space, err := unix.Openat2(unix.AT_FDCWD, request.Space, &unix.OpenHow{Flags: how.Flags, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	defer unix.Close(space)
	work, err := unix.Openat2(space, filepath.Join("islets", request.WorkIslet), how)
	if err != nil {
		return nil, err
	}
	defer unix.Close(work)
	open := func(name string) (*os.File, error) {
		fd, err := unix.Openat2(work, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH})
		if err != nil {
			return nil, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != request.Uid {
			unix.Close(fd)
			return nil, errors.New("unexpected restored file")
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	type entry struct {
		name string
		file *os.File
	}
	var entries []entry
	defer func() {
		for _, e := range entries {
			e.file.Close()
		}
	}()
	disk, err := open("current.qcow2")
	if err != nil {
		return nil, err
	}
	entries = append(entries, entry{"disk.qcow2", disk})
	if target.Nvram != "" {
		if f, err := open("firmware/" + nvramFile); err == nil {
			entries = append(entries, entry{nvramFile, f})
		} else if !errors.Is(err, unix.ENOENT) {
			return nil, err
		}
	}
	if target.Tpm != "" {
		tpm, err := unix.Openat2(work, "firmware/tpm", how)
		if err == nil {
			dir := os.NewFile(uintptr(tpm), "tpm")
			names, err := dir.Readdirnames(maxTPMFiles + 1)
			dir.Close()
			if err != nil && !errors.Is(err, io.EOF) || len(names) > maxTPMFiles {
				return nil, errors.New("invalid TPM state")
			}
			for _, name := range names {
				if !tpmFileName.MatchString(name) {
					return nil, errors.New("invalid TPM state")
				}
				f, err := open("firmware/tpm/" + name)
				if err != nil {
					return nil, err
				}
				entries = append(entries, entry{"tpm/" + name, f})
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return nil, err
		}
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	var input bytes.Buffer
	if err := frame.Write(&input, target, MaxFrame); err != nil {
		return nil, err
	}
	reader, writer := io.Pipe()
	go func() {
		w := tar.NewWriter(writer)
		var err error
		for _, e := range entries {
			info, statErr := e.file.Stat()
			if err = statErr; err != nil {
				break
			}
			if err = w.WriteHeader(&tar.Header{Name: e.name, Mode: 0600, Size: info.Size(), Typeflag: tar.TypeReg}); err != nil {
				break
			}
			if _, err = io.CopyN(w, e.file, info.Size()); err != nil {
				break
			}
		}
		if err == nil {
			err = w.Close()
		}
		writer.CloseWithError(err)
	}()
	defer reader.Close()
	cmd := exec.CommandContext(ctx, binary, "--managed-restore")
	cmd.Dir, cmd.Env = "/", []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = io.MultiReader(&input, reader)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Credential: &syscall.Credential{Uid: target.Uid, Gid: target.Gid, Groups: isletsGroups()}}
	cmd.Stderr = os.Stderr
	workShares.Pass(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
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

// restoreWorker writes, as its islet, the disk and firmware of the archive.
func restoreWorker() error {
	r, err := firmwareRequest()
	response := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
		defer cancel()
		err = readIsletState(ctx, r, os.Stdin, true)
	}
	if err != nil {
		response.Outcome = vaultv1.Outcome_OUTCOME_FAILED
		response.BackupError = "Le disque de cet îlot n’a pas pu être préparé."
		fmt.Fprintln(os.Stderr, err)
	}
	return frame.Write(os.Stdout, response, agentipc.MaxSize)
}
