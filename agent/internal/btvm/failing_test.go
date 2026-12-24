package btvm

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// A VM that keeps failing starts again without end, its starts spaced out,
// and is said failing meanwhile; turned off, it is no longer
// (ARCHITECTURE.md 11.6.5, « VM qui échoue »).
func TestFailingVMStartsAgainWithoutEnd(t *testing.T) {
	dir := t.TempDir()
	var sums string
	for _, name := range []string{"vmlinuz", "initramfs.cpio"} {
		data := []byte(name)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var starts atomic.Int32
		m := &Manager{Config: Config{Name: "test", Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")},
			Prepare: func(context.Context, sysvm.Account) error { return nil },
			Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				if args[0] == "create" {
					starts.Add(1)
				}
				return nil, errors.New("the VM stopped")
			}}
		m.SetAdapter(true)
		done := make(chan struct{})
		go func() { m.Run(ctx); close(done) }()
		time.Sleep(time.Hour)
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("the VM stopped starting again")
		default:
		}
		// Spaced up to a minute: some 60 starts in the hour.
		if n := starts.Load(); n < 50 || n > 70 {
			t.Fatalf("%d starts in an hour", n)
		}
		if s := m.State(); !s.Failed || !s.Enabled {
			t.Fatalf("state while failing: %+v", s)
		}
		if err := m.SetEnabled(false); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if s := m.State(); s.Failed {
			t.Fatalf("failing once off: %+v", s)
		}
		cancel()
		<-done
	})
}
