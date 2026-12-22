// Package tpmkeytest starts swtpm for the tests that keep a key in a TPM.
package tpmkeytest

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

	"github.com/osixia/atoll/agent/internal/tpmkey"
)

// Emulator starts swtpm with a fresh state, for the tests of this package
// and of its callers. It never opens or clears this computer's TPM.
func Emulator(t testing.TB) tpmkey.TPM {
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
		if ctrl, err := net.Dial("unix", filepath.Join(dir, "ctrl")); err == nil {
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
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err = os.Stat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("swtpm did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return tpmkey.AtSocket(socket)
}
