package btvm

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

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
