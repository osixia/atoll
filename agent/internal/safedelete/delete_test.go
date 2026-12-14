package safedelete

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveDoesNotFollowLinksOrTouchNeighbours(t *testing.T) {
	parent := t.TempDir()
	victim := t.TempDir()
	target := filepath.Join(parent, "alice")
	os.MkdirAll(filepath.Join(target, "nested"), 0700)
	os.WriteFile(filepath.Join(victim, "keep"), []byte("other person"), 0600)
	os.WriteFile(filepath.Join(target, "nested", "mine"), []byte("delete"), 0600)
	os.Symlink(victim, filepath.Join(target, "outside"))
	if err := Remove(context.Background(), parent, "alice"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(victim, "keep")); string(b) != "other person" {
		t.Fatal("followed a link")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("target remains")
	}
	if err := Remove(context.Background(), parent, "alice"); err != nil {
		t.Fatal("not idempotent", err)
	}
}

func TestRemoveRejectsPathsAndCancelledWork(t *testing.T) {
	parent := t.TempDir()
	os.Mkdir(filepath.Join(parent, "alice"), 0700)
	for _, name := range []string{"", ".", "..", "../alice", "/tmp/alice"} {
		if err := Remove(context.Background(), parent, name); err == nil {
			t.Fatal("accepted", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Remove(ctx, parent, "alice"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(parent, "alice")); err != nil {
		t.Fatal("cancelled removal changed target")
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(parent, link)
	if err := Remove(context.Background(), link, "alice"); err == nil {
		t.Fatal("followed parent link")
	}
}

func TestDirectoryOpenRefusesMountCrossing(t *testing.T) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	child, err := open(fd, "proc")
	if err == nil {
		unix.Close(child)
		t.Skip("proc is not a separate mount")
	}
	if !errors.Is(err, unix.EXDEV) {
		t.Fatalf("mount check: %v", err)
	}
}

func BenchmarkRemoveTree(b *testing.B) {
	parent := b.TempDir()
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		target := filepath.Join(parent, "alice")
		os.Mkdir(target, 0700)
		for i := range 1000 {
			if err := os.WriteFile(filepath.Join(target, fmt.Sprintf("file-%d", i)), []byte("data"), 0600); err != nil {
				b.Fatal(err)
			}
		}
		b.StartTimer()
		if err := Remove(context.Background(), parent, "alice"); err != nil {
			b.Fatal(err)
		}
	}
}
