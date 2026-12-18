package pointer

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchInput(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	refresh := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchInput(ctx, dir, func() { refresh <- struct{}{} })
	}()
	wait := func() {
		t.Helper()
		select {
		case <-refresh:
		case <-time.After(2 * time.Second):
			t.Fatal("no refresh")
		}
	}
	wait()
	tmp := filepath.Join(dir, "pending")
	name := filepath.Join(dir, "c13:80")
	if err := os.WriteFile(tmp, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, name); err != nil {
		t.Fatal(err)
	}
	wait()
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	wait()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not stop")
	}
}
