package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClipboardListenerWaitsForGuestAgent(t *testing.T) {
	dir, err := os.MkdirTemp("", "osixia-atoll-clip-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "clip.sock")
	ready := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveGuestClipboard(ctx, path, ready) }()
	select {
	case err := <-done:
		t.Fatalf("exited before guest was ready: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("listener published before readiness: %v", err)
	}
	close(ready)
	deadline := time.Now().Add(time.Second)
	for {
		c, err := net.DialTimeout("unix", path, 20*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener did not become available: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("listener did not stop on cancellation")
	}
}

func TestClipboardCancelledBeforeReadinessPublishesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clip.sock")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ready := make(chan struct{})
	close(ready)
	if err := serveGuestClipboard(ctx, path, ready); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled startup published listener: %v", err)
	}
}
