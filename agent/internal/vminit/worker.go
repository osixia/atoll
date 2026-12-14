package vminit

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// WorkerRoot contains only a hard link to the static agent, installed by
// sysvm-image.sh. There is no proc, sys, dev, tool, firmware or secret.
const WorkerRoot = "/worker"

const WorkerUID = 64001

// Worker is a child of the VM init, never a new VM. Only the control socket
// (fd 3) and the explicitly listed files (fd 4 onwards) cross the boundary.
// Stop/Wait always reap it; restarting it does not restart tunnels or rules.
type Worker struct {
	Port net.Conn
	Done <-chan struct{}
	cmd  *exec.Cmd
}

func (w *Worker) PID() int { return w.cmd.Process.Pid }

func StartWorker(ctx context.Context, mode string, args []string, files []*os.File) (*Worker, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parent, child := os.NewFile(uintptr(pair[0]), "worker-parent"), os.NewFile(uintptr(pair[1]), "worker-child")
	defer parent.Close()
	defer child.Close()
	port, err := net.FileConn(parent)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("/init", append([]string{mode}, args...)...)
	cmd.Dir, cmd.Env, cmd.Stderr = "/", []string{"GODEBUG=netdns=go", "GOMAXPROCS=1"}, os.Stderr
	cmd.ExtraFiles = append([]*os.File{child}, files...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Chroot: WorkerRoot, Credential: &syscall.Credential{Uid: WorkerUID, Gid: WorkerUID, Groups: []uint32{}},
	}
	// No Pdeathsig: Linux ties it to the creating OS thread, which Go may
	// retire while init remains healthy. Here init is PID 1; its death ends
	// the entire VM already, so workers cannot outlive it.
	if err := ctx.Err(); err != nil {
		port.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		port.Close()
		return nil, err
	}
	done := make(chan struct{})
	w := &Worker{Port: port, Done: done, cmd: cmd}
	go func() { _ = cmd.Wait(); port.Close(); close(done) }()
	return w, nil
}

func (w *Worker) Stop() {
	_ = w.Port.Close()
	_ = w.cmd.Process.Kill()
}

// Exchange serialises no state: its caller owns this control socket. Both
// directions, including a child that stops reading, have the same bound.
func (w *Worker) Deadline(ctx context.Context, limit time.Duration) func() {
	deadline := time.Now().Add(limit)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = w.Port.SetDeadline(deadline)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = w.Port.SetDeadline(time.Now()); close(done) })
	return func() {
		if !stop() {
			<-done
		}
		_ = w.Port.SetDeadline(time.Time{})
	}
}

func WorkerPort() (net.Conn, error) {
	f := os.NewFile(3, "worker-control")
	if f == nil {
		return nil, errors.New("no worker control socket")
	}
	defer f.Close()
	return net.FileConn(f)
}

func WorkerFiles(count int) []*os.File {
	files := make([]*os.File, count)
	for i := range files {
		files[i] = os.NewFile(uintptr(4+i), "worker-socket-"+strconv.Itoa(i))
	}
	return files
}
