package vault

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/osixia/atoll/agent/internal/personaldir"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
)

// CarryWorker is the flag of the vault service that copies, as an islet's
// account, its directory from one open descriptor (3) to another (4).
const CarryWorker = "--managed-carry-worker"

// carryIslet moves the directory of a managed islet between the space in
// clear and the open vault of the person, when the vault is created after or
// removed: its account copies it, through the two directories this service
// opened, never root through a directory the islet can change. "finish"
// empties then removes the copy left in clear.
func (v *Vaults) carryIslet(ctx context.Context, r *vaultv1.Request, w who) error {
	s := r.GetManagedStorage()
	action := r.GetManagedBackup().GetAction()
	if s == nil || !storageID.MatchString(s.Id) || s.Uid == 0 || s.Uid == w.uid || s.Uid >= 1<<31 || s.Gid == 0 || s.Gid >= 1<<31 ||
		action != "to-vault" && action != "to-clear" && action != "finish" {
		return errors.New("invalid managed islet carry")
	}
	release, err := v.lockIsletStorage(ctx, w.person)
	if err != nil {
		return err
	}
	defer release()
	if v.IsletMounts != "" {
		if err := v.unpublishIslet(filepath.Join(v.IsletMounts, w.person, s.Id)); err != nil {
			return err
		}
	}
	_, open, err := v.state(w)
	if err != nil {
		return err
	}
	if !open {
		return personaldir.ErrClosed
	}
	clear := filepath.Join(agentipc.People, strconv.FormatUint(uint64(w.uid), 10), w.person)
	from, to := clear, v.space(w.person)
	if action == "to-clear" {
		from, to = to, from
	}
	source, err := personaldir.Open(from, int(w.uid))
	if err != nil {
		return err
	}
	defer source.Close()
	src, err := source.OpenIsletStorage(s.Id, int(s.Uid), int(s.Gid))
	if err != nil {
		return err
	}
	defer src.Close()
	files := []*os.File{src}
	if action != "finish" {
		target, err := personaldir.Open(to, int(w.uid))
		if err != nil {
			return err
		}
		defer target.Close()
		dst, err := target.OpenIsletStorage(s.Id, int(s.Uid), int(s.Gid))
		if err != nil {
			return err
		}
		defer dst.Close()
		files = append(files, dst)
	}
	if err := v.runCarryWorker(ctx, action, s, files); err != nil {
		return err
	}
	if action == "finish" {
		return source.RemoveIsletStorage(s.Id, int(s.Uid), int(s.Gid))
	}
	return nil
}

func (v *Vaults) runCarryWorker(ctx context.Context, action string, s *vaultv1.ManagedStorage, files []*os.File) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	var input bytes.Buffer
	if err := frame.Write(&input, &vaultv1.ManagedBackup{Action: action, Uid: s.Uid, Gid: s.Gid}, 4096); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, binary, CarryWorker)
	cmd.Dir, cmd.Env, cmd.Stdin = "/", []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}, &input
	cmd.ExtraFiles = files
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Credential: &syscall.Credential{Uid: s.Uid, Gid: s.Gid}}
	if v.Hold != nil {
		v.Hold(cmd)
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	var response vaultv1.Response
	readErr := frame.Read(io.LimitReader(out, 4096+4), &response, 4096, nil)
	if readErr != nil {
		_ = cmd.Process.Kill()
	}
	if err := errors.Join(readErr, cmd.Wait()); err != nil {
		return err
	}
	if response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New("the islet's directory could not be carried")
	}
	return nil
}
