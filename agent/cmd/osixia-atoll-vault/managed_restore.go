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
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/contracts/strictjson"
	"golang.org/x/sys/unix"
)

// restorePlan is an islet of the import the agent applied, as it sealed it
// (ARCHITECTURE.md 8.6): its layers, the first over the disk and the last
// over its image, its disk and its firmware, each a file of the package with
// its print. The agent sends it in the argument of the islet.
type restorePlan struct {
	Layers   []portable.File `json:"layers,omitempty"`
	Disk     portable.File   `json:"disk"`
	Firmware []portable.File `json:"firmware,omitempty"`
}

var (
	restoreLayerPath = regexp.MustCompile(`^islets/images/[a-f0-9]{64}/reference\.qcow2$`)
	restoreDiskPath  = regexp.MustCompile(`^islets/([a-z0-9-]{1,32})/disk\.qcow2$`)
)

// restoreRoom is the message for a disk that does not fit, for the person.
const restoreRoom = "Il manque de la place pour préparer le disque. Libérez de la place, puis reprenez l’import."

// parsePlan reads the plan strictly: the files of one islet, known names,
// bounded sizes, extents in order.
func parsePlan(raw string) (restorePlan, error) {
	var p restorePlan
	invalid := errors.New("invalid restore plan")
	if strictjson.Unmarshal([]byte(raw), &p) != nil || len(p.Layers) > 32 {
		return p, invalid
	}
	m := restoreDiskPath.FindStringSubmatch(p.Disk.Path)
	if m == nil || p.Disk.Size > diskimage.MaxPortableCapacity+(1<<30) {
		return p, invalid
	}
	islet := "islets/" + m[1] + "/"
	all := append([]portable.File{p.Disk}, p.Layers...)
	for _, f := range p.Layers {
		if !restoreLayerPath.MatchString(f.Path) || f.Size > diskimage.MaxPortableCapacity+(1<<30) {
			return p, invalid
		}
	}
	nvram, tpm := false, 0
	for _, f := range p.Firmware {
		relative, ok := strings.CutPrefix(f.Path, islet)
		switch {
		case ok && relative == nvramFile && !nvram && f.Size <= maxNVRAM:
			nvram = true
		case ok && strings.HasPrefix(relative, "tpm/") && tpmFileName.MatchString(relative[4:]) && tpm < maxTPMFiles && f.Size <= maxTPMFile:
			tpm++
		default:
			return p, invalid
		}
		all = append(all, f)
	}
	if portable.Validate(all) != nil {
		return p, invalid
	}
	return p, nil
}

// staged is where the islet's worker writes each file of the plan, in the
// order the service sends them.
func (p restorePlan) staged() []string {
	names := make([]string, 0, len(p.Layers)+1+len(p.Firmware))
	for i := range p.Layers {
		names = append(names, "layer-"+strconv.Itoa(i)+".qcow2")
	}
	names = append(names, "disk.qcow2")
	for _, f := range p.Firmware {
		if path.Base(f.Path) == nvramFile && !strings.Contains(f.Path, "/tpm/") {
			names = append(names, nvramFile)
		} else {
			names = append(names, "tpm/"+path.Base(f.Path))
		}
	}
	return names
}

func (p restorePlan) files() []portable.File {
	return append(append(append([]portable.File{}, p.Layers...), p.Disk), p.Firmware...)
}

// runRestore gives the new managed islet of target the disk and firmware of
// the import (ARCHITECTURE.md 8.6). The files of the package, in the space of
// the person, are the session's: each is opened here once (regular, a single
// link, no symbolic link nor mount on the way) and its allocated bytes
// streamed to a process of the islet's account, which checks them against
// the print the agent sealed while it writes them, out of the session's
// reach, and only then uses them.
func runRestore(ctx context.Context, request *vaultv1.Request) (*vaultv1.Response, error) {
	target := request.GetManagedBackup()
	if err := validFirmware(target); err != nil {
		return nil, err
	}
	if !managedImagePrint.MatchString(target.ReferenceImage) || target.Capacity <= 0 || request.Uid < 1 || request.Uid == target.Uid {
		return nil, errors.New("invalid restore")
	}
	plan, err := parsePlan(target.Argument)
	if err != nil {
		return nil, err
	}
	// Firmware the islet does not have is not given.
	firmware := plan.Firmware[:0:0]
	for _, f := range plan.Firmware {
		if strings.Contains(f.Path, "/tpm/") && target.Tpm != "" || !strings.Contains(f.Path, "/tpm/") && target.Nvram != "" {
			firmware = append(firmware, f)
		}
	}
	plan.Firmware = firmware
	person := filepath.Base(filepath.Dir(filepath.Dir(target.Disk)))
	if request.Person != person || request.Space != filepath.Join(agentipc.Spaces, person) &&
		request.Space != filepath.Join(agentipc.People, strconv.FormatUint(uint64(request.Uid), 10), person) {
		return nil, errors.New("invalid space")
	}
	files, err := openPackageFiles(request.Space, request.Uid, plan.files())
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	argument, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	target.Argument = string(argument)
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	var input bytes.Buffer
	if err := frame.Write(&input, target, vault.MaxRestoreFrame); err != nil {
		return nil, err
	}
	reader, writer := io.Pipe()
	go func() {
		var err error
		for i, f := range plan.files() {
			if _, err = io.CopyN(writer, f.Reader(files[i]), f.StoredSize()); err != nil {
				break
			}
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

// openPackageFiles opens the files of the package of the space, each as a
// file of the session account uid of its size.
func openPackageFiles(space string, uid uint32, want []portable.File) ([]*os.File, error) {
	how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH}
	// The vault is mounted on the space: reaching it crosses that mount,
	// through directories of root alone; inside, no mount is crossed.
	root, err := unix.Openat2(unix.AT_FDCWD, space, &unix.OpenHow{Flags: how.Flags, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	content, err := unix.Openat2(root, portable.PackageName+"/content", how)
	if err != nil {
		return nil, err
	}
	defer unix.Close(content)
	files := make([]*os.File, 0, len(want))
	for _, f := range want {
		fd, err := unix.Openat2(content, f.Path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH})
		if err == nil {
			var st unix.Stat_t
			if err = unix.Fstat(fd, &st); err == nil && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != uid || st.Size != f.Size) {
				err = errors.New("unexpected file of the import")
			}
			if err != nil {
				unix.Close(fd)
			}
		}
		if err != nil {
			for _, opened := range files {
				opened.Close()
			}
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		files = append(files, os.NewFile(uintptr(fd), f.Path))
	}
	return files, nil
}

// restoreWorker writes, as its islet, the disk and firmware of the plan.
func restoreWorker() error {
	r, err := workerRequest(vault.MaxRestoreFrame)
	response := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
		defer cancel()
		var plan restorePlan
		plan, err = parsePlan(r.Argument)
		if err == nil {
			var reference string
			var parents []string
			reference, parents, err = referenceChain(r)
			if err == nil {
				err = restoreIslet(ctx, r, plan, os.Stdin, reference, parents)
			}
		}
	}
	if err != nil {
		response.Outcome = vaultv1.Outcome_OUTCOME_FAILED
		response.BackupError = "Le disque de cet îlot n’a pas pu être préparé."
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
			response.BackupError = restoreRoom
		}
		fmt.Fprintln(os.Stderr, err)
	}
	return frame.Write(os.Stdout, response, agentipc.MaxSize)
}

// restoreIslet writes each file of the plan read from in into a staging
// directory of the islet, its print checked on the very bytes written, then
// sets the layers and the disk over the islet's reference, flattens them in
// confined QEMU over that reference alone, and puts the disk and firmware in
// place. Nothing is used before every file is written and checked.
func restoreIslet(ctx context.Context, r *vaultv1.ManagedBackup, plan restorePlan, in io.Reader, reference string, parents []string) error {
	dir := filepath.Dir(r.Disk)
	staging := filepath.Join(dir, ".restore")
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	if err := os.Mkdir(staging, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := os.Mkdir(filepath.Join(staging, "tpm"), 0700); err != nil {
		return err
	}
	var needed int64
	for _, f := range plan.files() {
		needed += f.StoredSize()
	}
	var space unix.Statfs_t
	if err := unix.Statfs(staging, &space); err != nil {
		return err
	}
	if block := int64(space.Frsize); block > 0 && needed > 0 && uint64((needed-1)/block+1) > space.Bavail {
		return unix.ENOSPC
	}
	names := plan.staged()
	nvram := false
	for i, f := range plan.files() {
		if err := writeChecked(filepath.Join(staging, names[i]), f, in); err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
		nvram = nvram || names[i] == nvramFile
	}
	if n, _ := in.Read(make([]byte, 1)); n != 0 {
		return errors.New("data after the files of the import")
	}
	tools := diskimage.Tools{}
	parent := reference
	parents = append([]string{}, parents...)
	for i := len(plan.Layers) - 1; i >= 0; i-- {
		layer := filepath.Join(staging, names[i])
		if _, err := tools.Rebase(ctx, layer, parent, r.Capacity); err != nil {
			return err
		}
		parent = layer
		parents = append(parents, layer)
	}
	source := filepath.Join(staging, "disk.qcow2")
	capacity, err := tools.Rebase(ctx, source, parent, r.Capacity)
	if err != nil {
		return err
	}
	output := filepath.Join(staging, "current.qcow2")
	if err := tools.Convert(ctx, source, output, reference, parents, capacity); err != nil {
		return err
	}
	// Conversion has closed its inputs: release them before the disk.
	for i := range len(plan.Layers) + 1 {
		if err := os.Remove(filepath.Join(staging, names[i])); err != nil {
			return err
		}
	}
	if err := os.Rename(output, r.Disk); err != nil {
		return err
	}
	return placeFirmware(r, staging, nvram)
}

// writeChecked writes the allocated bytes of f read from in at their place
// in a new file name, and checks their print and their count.
func writeChecked(name string, f portable.File, in io.Reader) error {
	out, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	h := sha256.New()
	writer := portable.NewWriter(out, f)
	if _, err := io.CopyN(io.MultiWriter(writer, h), in, f.StoredSize()); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != f.Print {
		return errors.New("a file of the import does not match its print")
	}
	return errors.Join(writer.Finish(), out.Close())
}
