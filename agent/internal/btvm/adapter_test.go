package btvm

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
)

func TestAdapterWaitsForSetupAndRevokesExistingRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &Manager{}
		m.SetAdapter(true)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		attached := make(chan context.Context, 1)
		wait := func() {
			go func() { attached <- m.WaitAdapter(ctx) }()
			synctest.Wait()
			if len(attached) != 0 {
				t.Fatal("attached too early")
			}
		}
		ready := func(setup uint64) {
			m.mu.Lock()
			m.cid, m.generation = 5, 2
			m.status = &btvmv1.Status{Ready: true, Setup: setup}
			m.syncAdapterLocked()
			m.mu.Unlock()
			synctest.Wait()
		}
		wait()
		ready(1)
		if len(attached) != 0 {
			t.Fatal("accepted a previous setup")
		}
		ready(2)
		live := <-attached
		m.SetForbidden(true)
		if live.Err() == nil {
			t.Fatal("policy left an active relay")
		}
		wait()
		time.Sleep(time.Hour)
		m.SetForbidden(false)
		live = <-attached
		m.disconnected()
		if live.Err() == nil {
			t.Fatal("relay survived VM loss")
		}
		wait()
		ready(2)
		live = <-attached
		if err := m.SetEnabled(false); err != nil || live.Err() == nil {
			t.Fatal("turning Bluetooth off left a relay")
		}
		wait()
		cancel()
		if (<-attached).Err() == nil {
			t.Fatal("wait survived removal")
		}
	})
}

func TestBluetoothRetriesRefusedStopThenSleeps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		var stopped atomic.Bool
		var calls atomic.Int32
		m := &Manager{Config: Config{Name: "test"}, Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			calls.Add(1)
			switch args[0] {
			case "list":
				if !stopped.Load() {
					return []byte("test\n"), nil
				}
			case "destroy":
				if time.Since(start) < retry {
					return nil, errors.New("stop refused")
				}
				stopped.Store(true)
			}
			return nil, nil
		}}
		go m.Run(ctx)
		synctest.Wait()
		if stopped.Load() || calls.Load() == 0 {
			t.Fatal("expected a refused stop without an adapter")
		}
		time.Sleep(retry)
		synctest.Wait()
		if !stopped.Load() {
			t.Fatal("the VM is still running after a refused stop")
		}
		idle := calls.Load()
		time.Sleep(time.Hour)
		synctest.Wait()
		if calls.Load() != idle {
			t.Fatal("polling while Bluetooth is idle")
		}
	})
}

// Without an adapter held by the USB VM, the VM does not start, even on.
func TestStartsWithAnAdapterOnly(t *testing.T) {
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
	var mu sync.Mutex
	created := 0
	m := &Manager{Config: Config{Name: "test", Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")},
		Prepare: func(context.Context, sysvm.Account) error { return nil },
		Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			if args[0] == "create" {
				mu.Lock()
				created++
				mu.Unlock()
				return nil, fmt.Errorf("no libvirt here")
			}
			return nil, nil
		}}
	if err := m.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	count := func() int { mu.Lock(); defer mu.Unlock(); return created }
	time.Sleep(100 * time.Millisecond)
	if count() != 0 {
		t.Fatal("started without an adapter")
	}
	m.SetAdapter(true)
	for deadline := time.Now().Add(2 * time.Second); count() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not started with its adapter")
		}
	}
}

// Its adapter gone, the running VM stops AdapterGrace after, unless the
// adapter came back; turned off, at once.
func TestStopsWithoutItsAdapter(t *testing.T) {
	grace := AdapterGrace
	AdapterGrace = 50 * time.Millisecond
	defer func() { AdapterGrace = grace }()
	m := &Manager{}
	if err := m.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	m.SetAdapter(true)
	wake := m.wake
	watch := func() (context.Context, chan struct{}) {
		run, stop := context.WithCancel(context.Background())
		ended := make(chan struct{})
		go func() { m.stopWhenOff(run, stop, wake); close(ended) }()
		return run, ended
	}
	run, ended := watch()
	m.SetAdapter(false)
	time.Sleep(10 * time.Millisecond)
	m.SetAdapter(true)
	time.Sleep(100 * time.Millisecond)
	if run.Err() != nil {
		t.Fatal("stopped though its adapter came back")
	}
	m.SetAdapter(false)
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("still running without its adapter")
	}
	if run.Err() == nil {
		t.Fatal("not stopped")
	}
	m.SetAdapter(true)
	run, ended = watch()
	if err := m.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("still running turned off")
	}
}
