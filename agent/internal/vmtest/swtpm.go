package vmtest

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// SWTPM starts a fresh, disposable TPM and returns its Unix socket.
// It never opens the computer's TPM.
func SWTPM(t *testing.T) string {
	t.Helper()
	binary, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not installed")
	}
	dir, err := os.MkdirTemp("", "atoll-tpm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "data")
	var log bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, binary, "socket", "--tpm2", "--tpmstate", "dir="+dir, "--server", "type=unixio,path="+socket, "--ctrl", "type=unixio,path="+filepath.Join(dir, "ctrl"), "--flags", "not-need-init,startup-clear")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	cmd.Stdout = &log
	cmd.Stderr = &log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Stopped by its control channel: a signal may be refused, AppArmor
		// confining swtpm on some systems.
		if ctrl, err := net.DialTimeout("unix", filepath.Join(dir, "ctrl"), time.Second); err == nil {
			_ = ctrl.SetDeadline(time.Now().Add(time.Second))
			_, _ = ctrl.Write([]byte{0, 0, 0, 3}) // CMD_SHUTDOWN
			_, _ = ctrl.Read(make([]byte, 4))
			ctrl.Close()
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	})
	// The socket is there before swtpm listens on it: only a connection taken
	// tells that it started, late on a busy computer.
	deadline := time.Now().Add(15 * time.Second)
	for {
		probe, err := net.Dial("unix", socket)
		if err == nil {
			probe.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("swtpm did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return socket
}
