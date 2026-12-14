package vaultwork

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// The test binary stands for a worker: it inherits the lock, starts a long
// program that outlives it, gives its process number and ends.
func TestMain(m *testing.M) {
	if os.Getenv("VAULTWORK_TEST_WORKER") == "1" {
		if err := Inherit(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if _, ok := os.LookupEnv(envFD); ok {
			fmt.Fprintln(os.Stderr, "the descriptors stay named for the programs")
			os.Exit(2)
		}
		long := exec.Command("sleep", "60")
		long.Env = []string{"PATH=/usr/bin:/bin"}
		if err := long.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Println(long.Process.Pid)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestShareAndExclusive(t *testing.T) {
	dir := t.TempDir()
	shares, err := Share(dir, "p1", "p1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if _, err := Exclusive(ctx, dir, "p1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exclusive while a work holds it: %v", err)
	}
	cancel()
	// Another person is not concerned.
	other, err := Exclusive(context.Background(), dir, "p2")
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	got := make(chan error, 1)
	go func() {
		f, err := Exclusive(context.Background(), dir, "p1")
		if err == nil {
			defer f.Close()
			start := time.Now()
			_, err = Share(dir, "p1")
			if !errors.Is(err, ErrLocked) {
				err = fmt.Errorf("new work admitted: %v", err)
			} else if time.Since(start) > time.Second {
				err = errors.New("the refusal waited")
			} else {
				err = nil
			}
		}
		got <- err
	}()
	time.Sleep(100 * time.Millisecond)
	shares.Close()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exclusive not taken after the work ended")
	}
	// Let go, work is admitted again.
	s, err := Share(dir, "p1")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestRefusesLinksAndOtherNames(t *testing.T) {
	dir := t.TempDir()
	for _, person := range []string{"", "../p1", "P1", "p1/x", "abcdefghijklmnopqrstuvwxyz0123456"} {
		if _, err := Share(dir, person); err == nil {
			t.Fatalf("%q accepted", person)
		}
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "vault-work-p1.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := Share(dir, "p1"); err == nil {
		t.Fatal("a link followed")
	}
	if err := os.WriteFile(filepath.Join(dir, "vault-work-p2.lock"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Exclusive(context.Background(), dir, "p2"); err == nil {
		t.Fatal("a lock readable by others accepted")
	}
}

// A worker started by a lost request leaves a program running: the lock
// stays held until that program ends, the worker itself gone.
func TestProgramOfAWorkerKeepsTheLock(t *testing.T) {
	dir := t.TempDir()
	shares, err := Share(dir, "p1")
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	worker := exec.Command(binary)
	worker.Env = []string{"VAULTWORK_TEST_WORKER=1", "PATH=/usr/bin:/bin"}
	// Descriptors before the lock, as a carry worker has.
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	worker.ExtraFiles = []*os.File{null, null}
	shares.Pass(worker)
	if want := envFD + "=5"; worker.Env[len(worker.Env)-1] != want {
		t.Fatalf("environment %q, want %q", worker.Env, want)
	}
	worker.Stderr = os.Stderr
	out, err := worker.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Wait(); err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(line[:len(line)-1])
	if err != nil {
		t.Fatal(err)
	}
	long, _ := os.FindProcess(pid)
	defer long.Kill()
	shares.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := Exclusive(ctx, dir, "p1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock free while the program of the worker runs: %v", err)
	}
	if err := long.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	// Reaped by init: wait for its end through the lock.
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f, err := Exclusive(ctx, dir, "p1")
	if err != nil {
		t.Fatalf("lock not free once the program ended: %v", err)
	}
	f.Close()
}

func TestInheritRefusesWhatIsNotALock(t *testing.T) {
	t.Setenv(envFD, "1")
	if err := Inherit(); err == nil {
		t.Fatal("standard output taken for a lock")
	}
	t.Setenv(envFD, "x")
	if err := Inherit(); err == nil {
		t.Fatal("invalid descriptor accepted")
	}
}
