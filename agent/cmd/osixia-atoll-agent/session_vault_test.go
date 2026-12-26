package main

import (
	"context"
	"errors"
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The vault closes at the end of the session, unless a session counts
// again, the vault is not open or the computer is locked; a vault still in
// use stays open.
func TestSessionVaultEnded(t *testing.T) {
	ctx := context.Background()
	var known, open, locked bool
	var refused, closeErr error
	closes, changes := 0, 0
	s := &sessionVault{
		known: func() bool { return known },
		begin: func() (func(), error) {
			if refused != nil {
				return nil, refused
			}
			return func() {}, nil
		},
		open: func() bool { return open },
		close: func(context.Context) error {
			closes++
			if closeErr == nil {
				open, locked = false, true
			}
			return closeErr
		},
		locked:  func() bool { return locked },
		changed: func() { changes++ },
	}
	open = true
	known = true
	s.ended(ctx)
	known = false
	refused = errStationLocked
	s.ended(ctx)
	if closes != 0 {
		t.Fatalf("closed while a session counts or locked: %d", closes)
	}
	refused, closeErr = nil, errVaultBusy
	s.ended(ctx)
	if closes != 1 || !open || changes != 0 {
		t.Fatalf("busy: %d closes, open %v, %d changes", closes, open, changes)
	}
	closeErr = nil
	s.ended(ctx)
	if closes != 2 || open || changes != 1 {
		t.Fatalf("close: %d closes, open %v, %d changes", closes, open, changes)
	}
	s.ended(ctx)
	if closes != 2 {
		t.Fatal("closed again once closed")
	}
}

// A vault still in use at the end of the session: the islets closed, then
// the vault; once only, and not when a session counts again meanwhile.
func TestSessionVaultClosesIslets(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	open, on, known := true, true, false
	closes := 0
	done := make(chan struct{}, 2)
	s := &sessionVault{
		known: func() bool { mu.Lock(); defer mu.Unlock(); return known },
		begin: func() (func(), error) { return func() {}, nil },
		open:  func() bool { mu.Lock(); defer mu.Unlock(); return open },
		close: func(context.Context) error {
			mu.Lock()
			defer mu.Unlock()
			closes++
			if on {
				return errVaultBusy
			}
			open = false
			return nil
		},
		locked:  func() bool { return false },
		changed: func() {},
	}
	s.closeIslets = func(ctx context.Context) {
		mu.Lock()
		on = false
		mu.Unlock()
		done <- struct{}{}
	}
	s.ended(ctx)
	<-done
	deadline := time.Now().Add(5 * time.Second)
	for s.open() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.open() || closes != 2 {
		t.Fatalf("open %v after %d closes", s.open(), closes)
	}
	// The closing ends just after the vault closed: another one, asked
	// before, would not close the islets.
	for ended := false; !ended; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the closing did not end")
		}
		s.mu.Lock()
		ended = !s.closing
		s.mu.Unlock()
	}
	// A session that counts again stops the closing: the vault stays open.
	mu.Lock()
	open, on, closes = true, true, 0
	mu.Unlock()
	s.closeIslets = func(ctx context.Context) {
		mu.Lock()
		known = true
		mu.Unlock()
		<-ctx.Done()
		done <- struct{}{}
	}
	s.ended(ctx)
	<-done
	time.Sleep(50 * time.Millisecond)
	if !s.open() || closes != 1 {
		t.Fatalf("open %v after %d closes", s.open(), closes)
	}
}

func TestSessionReturnsBeforeIsletShutdown(t *testing.T) {
	s := &sessionVault{
		closing:     true,
		known:       func() bool { return true },
		closeIslets: func(context.Context) { t.Fatal("closed islets of a returning session") },
	}
	s.closeThen(t.Context())
	if s.closing {
		t.Fatal("next session cannot close its islets")
	}
}

// waitExit tells a process ended within the delay, not one still running.
func TestWaitExit(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	fd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if errors.Is(err, unix.ENOSYS) {
		cmd.Process.Kill()
		t.Skip("no pidfd")
	} else if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if waitExit(fd, 50*time.Millisecond) {
		t.Fatal("running process said ended")
	}
	cmd.Process.Kill()
	cmd.Wait()
	if !waitExit(fd, time.Second) {
		t.Fatal("ended process not seen")
	}
}
