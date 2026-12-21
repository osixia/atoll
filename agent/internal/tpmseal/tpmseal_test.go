package tpmseal

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
)

// These tests execute the real encrypted HMAC sessions against swtpm, with
// isolated fresh state. They never open or clear this computer's TPM.
func emulator(t *testing.T) TPM {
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
	return TPM{Path: socket, openDevice: linuxudstpm.Open}
}
func TestSealAndChangeAuth(t *testing.T) {
	tpm := emulator(t)
	secret := bytes.Repeat([]byte{42}, 32)
	old := bytes.Repeat([]byte{1}, 32)
	next := bytes.Repeat([]byte{2}, 32)
	public, private, err := tpm.Seal(secret, old)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := tpm.Unseal(public, private, old); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("unseal: %x %v", got, err)
	}
	if _, err = tpm.Unseal(public, private, next); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong authorization: %v", err)
	}
	changed, err := tpm.ChangeAuth(public, private, old, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tpm.Unseal(public, changed, old); !errors.Is(err, ErrAuth) {
		t.Fatalf("old code on new object: %v", err)
	}
	if got, err := tpm.Unseal(public, changed, next); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("changed object: %x %v", got, err)
	}
	// ObjectChangeAuth cannot revoke copies: keep this accepted limitation
	// visible in an executable test, until monotonic state prevents replay.
	if got, err := tpm.Unseal(public, private, old); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("old copy: %x %v", got, err)
	}
}
func TestLockoutIsNotWrongCode(t *testing.T) {
	tpm := emulator(t)
	auth := bytes.Repeat([]byte{1}, 32)
	pub, priv, err := tpm.Seal(bytes.Repeat([]byte{7}, 32), auth)
	if err != nil {
		t.Fatal(err)
	}
	// swtpm's fresh TPM has the standard DA settings. Reach its limit
	// without altering the TPM's lockout hierarchy or parameters.
	locked := false
	for range 40 {
		_, err = tpm.Unseal(pub, priv, bytes.Repeat([]byte{2}, 32))
		if errors.Is(err, ErrLockout) {
			locked = true
			break
		}
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("wrong try: %v", err)
		}
	}
	if !locked {
		t.Fatal("TPM did not enforce its DA limit")
	}
	if _, err = tpm.Unseal(pub, priv, auth); !errors.Is(err, ErrLockout) {
		t.Fatalf("correct code during lockout: %v", err)
	}
}

func TestLockout(t *testing.T) {
	tpm := emulator(t)
	l, err := tpm.Lockout()
	if err != nil || l.Protected || l.MaxTries == 0 {
		t.Fatalf("fresh TPM: %+v %v", l, err)
	}
	t.Logf("swtpm: %+v", l)
	auth := bytes.Repeat([]byte{7}, 32)
	if err := tpm.ChangeLockout(nil, auth); err != nil {
		t.Fatal(err)
	}
	if l, err := tpm.Lockout(); err != nil || !l.Protected {
		t.Fatalf("lockout authorization set: %+v %v", l, err)
	}
	next := bytes.Repeat([]byte{8}, 32)
	if err := tpm.ChangeLockout(auth, next); err != nil {
		t.Fatal(err)
	}
	if err := tpm.ChangeLockout(auth, auth); !errors.Is(err, ErrAuth) {
		t.Fatalf("former authorization: %v", err)
	}
	// A wrong lockout authorization blocks the lockout for its recovery.
	if err := tpm.ChangeLockout(next, nil); !errors.Is(err, ErrLockout) {
		t.Fatalf("right after a wrong one: %v", err)
	}
}

func TestLockoutParametersAndReset(t *testing.T) {
	tpm := emulator(t)
	auth := bytes.Repeat([]byte{7}, 32)
	if err := tpm.ChangeLockout(nil, auth); err != nil {
		t.Fatal(err)
	}
	if err := tpm.LockoutParameters(auth, 2, 600, 1); err != nil {
		t.Fatal(err)
	}
	if l, err := tpm.Lockout(); err != nil || l.MaxTries != 2 || l.Interval != 600 || l.Recovery != 1 {
		t.Fatalf("parameters: %+v %v", l, err)
	}
	// Two wrong values: the TPM waits, a sealed secret no longer opens.
	right, wrong := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	public, private, err := tpm.Seal([]byte("secret"), right)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := tpm.Unseal(public, private, wrong); !errors.Is(err, ErrAuth) {
			t.Fatalf("wrong: %v", err)
		}
	}
	if _, err := tpm.Unseal(public, private, right); !errors.Is(err, ErrLockout) {
		t.Fatalf("waiting: %v", err)
	}
	if l, err := tpm.Lockout(); err != nil || !l.Waiting || l.Failures != 2 {
		t.Fatalf("not told waiting: %+v %v", l, err)
	}
	if err := tpm.LockoutReset(bytes.Repeat([]byte{9}, 32)); !errors.Is(err, ErrAuth) {
		t.Fatalf("reset by a wrong authorization: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if err := tpm.LockoutReset(auth); err != nil {
		t.Fatal(err)
	}
	if got, err := tpm.Unseal(public, private, right); err != nil || string(got) != "secret" {
		t.Fatalf("after the reset: %q %v", got, err)
	}
	if l, err := tpm.Lockout(); err != nil || l.Waiting || l.Failures != 0 {
		t.Fatalf("still told waiting: %+v %v", l, err)
	}
}
