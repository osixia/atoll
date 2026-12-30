package tpmcounter

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/vmtest"
)

func newCounter(t *testing.T) func(uint32) *Counter {
	t.Helper()
	device, err := linuxudstpm.Open(vmtest.SWTPM(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { device.Close() })
	return func(index uint32) *Counter {
		t.Helper()
		c := &Counter{tpm: device, index: tpm2.TPMHandle(index)}
		if err := c.define(); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Read(); err != nil || n != 0 {
			t.Fatalf("uninitialized index %#x: %d, %v", index, n, err)
		}
		return c
	}
}

func TestIndependentCounters(t *testing.T) {
	counter := newCounter(t)
	increment := func(c *Counter) uint64 {
		t.Helper()
		n, err := c.Increment()
		if err != nil || n == 0 {
			t.Fatalf("increment %#x: %d, %v", c.index, n, err)
		}
		return n
	}
	tries := counter(Index)
	increment(tries)
	before := increment(tries)
	state := counter(SecurityIndex)
	first := increment(state)
	t.Logf("vault tries %d, initial security generation %d", before, first)
	if n, err := tries.Read(); err != nil || n != before {
		t.Fatalf("vault tries changed: %d, %v", n, err)
	}
	increment(tries)
	if n, err := state.Read(); err != nil || n != first {
		t.Fatalf("security generation changed: %d, %v", n, err)
	}
	if n := increment(state); n != first+1 {
		t.Fatalf("security generation %d after %d", n, first)
	}
}

// Restore a whole earlier file from before the administrator code was
// required. The TPM state lives outside the restored directory.
func TestAdministratorRollbackWithSWTPM(t *testing.T) {
	state := newCounter(t)(SecurityIndex)
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := admin.OpenCounted(path, state, nil)
	if err != nil || !a.Allowed() {
		t.Fatalf("new installation: %v", err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetInitial(make([]byte, 48)); err != nil {
		t.Fatal(err)
	}
	if a, err = admin.OpenCounted(path, state, nil); err != nil || a.Allowed() {
		t.Fatalf("protected restart: %v", err)
	}
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	if a, err = admin.OpenCounted(path, state, nil); !errors.Is(err, admin.ErrRollback) || a.Allowed() {
		t.Fatalf("restored file: %v", err)
	}
}

// The floors of the other files of the security state, by a real counter:
// an older one is refused, the counter defined again keeps nothing open.
func TestFloorsWithSWTPM(t *testing.T) {
	counter := newCounter(t)
	state := counter(SecurityIndex)
	path := filepath.Join(t.TempDir(), "admin.json")
	open := func(revision uint64) error {
		t.Helper()
		a, err := admin.OpenCounted(path, state, nil)
		if err != nil {
			return err
		}
		err = a.Protect("policies", map[string]uint64{"mdm/computer/": revision}, true)
		if (err == nil) != a.Allowed() || (err == nil) != (a.CheckGeneration() == nil) {
			t.Fatalf("revision %d: %v, open %v", revision, err, a.Allowed())
		}
		return err
	}
	if err := open(3); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := open(4); err != nil {
		t.Fatal(err)
	}
	if err := open(3); !errors.Is(err, admin.ErrOlder) {
		t.Fatalf("older policies: %v", err)
	}
	if err := open(4); err != nil {
		t.Fatalf("policies of now: %v", err)
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := open(3); !errors.Is(err, admin.ErrRollback) {
		t.Fatalf("older disk: %v", err)
	}
}
