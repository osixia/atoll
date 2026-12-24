package fwvm

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// The account is published without the lock Block waits for, the creation
// has a time of its own, and the paths are closed again whatever it took.
func TestStartTimes(t *testing.T) {
	dir := t.TempDir()
	var manifest string
	for _, name := range []string{"kernel", "initramfs"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		manifest += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(name)), name)
	}
	if err := os.WriteFile(filepath.Join(dir, sysvm.Manifest), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	created, closed := false, 0
	m := &Manager{Config: Config{Name: "fw", Kernel: filepath.Join(dir, "kernel"), Initramfs: filepath.Join(dir, "initramfs")}}
	m.Command = func(context.Context, string, ...string) error { return nil }
	m.Sysctl = func(string, string) error { return nil }
	m.SetLink = func(ctx context.Context, _ string, up bool) error {
		if created && !up && ctx.Err() == nil {
			closed++
		}
		return nil
	}
	m.Prepare = func(ctx context.Context, a sysvm.Account) error {
		short, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		unlock, err := m.control.Lock(short)
		if err != nil {
			t.Error("the account is published under the lock")
			return err
		}
		unlock()
		time.Sleep(300 * time.Millisecond)
		return nil
	}
	m.Virsh = func(ctx context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] != "create" {
			return nil, nil
		}
		if until, bounded := ctx.Deadline(); !bounded || time.Until(until) < PlanTime-250*time.Millisecond {
			t.Error("the creation has only what is left")
		}
		created = true
		cancel()
		return nil, errors.New("too late")
	}
	if err := m.start(parent); err == nil || !created || closed != len(paths) {
		t.Fatal(err, created, closed, len(paths))
	}
}
