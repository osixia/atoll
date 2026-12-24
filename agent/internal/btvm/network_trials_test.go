package btvm

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func trialConnect(t *testing.T, m *Manager, peer net.Conn) (uint64, <-chan btvmv1.Error) {
	t.Helper()
	result := make(chan btvmv1.Error, 1)
	go func() {
		e, err := m.Command(t.Context(), &btvmv1.Command{Action: &btvmv1.Command_Connect{Connect: "AA:BB:CC:DD:EE:02"}})
		if err != nil {
			t.Error(err)
		}
		result <- e
	}()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var msg btvmv1.HostMessage
	if err := frame.Read(peer, &msg, MaxFrame, nil); err != nil {
		t.Fatal(err)
	}
	if msg.GetCommand().GetConnect() == "" {
		t.Fatal("no connect request")
	}
	return msg.GetCommand().Id, result
}

func TestNetworkTrialsLockDuringBluetoothConnection(t *testing.T) {
	host, peer := net.Pipe()
	defer host.Close()
	defer peer.Close()
	const kbd = "AA:BB:CC:DD:EE:01"
	var locked atomic.Bool
	m := &Manager{Locked: locked.Load, conn: host, status: &btvmv1.Status{Ready: true, Adapter: true, Devices: []*btvmv1.Device{{Address: kbd, Paired: true, Connected: true}}}}
	m.load()
	m.acceptedKeyboards = []string{kbd}
	events := 0
	m.newInput = func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (usbvm.Replayer, error) {
		return fakeReplay{&events}, nil
	}
	if err := m.input(inputDevice(1, kbd, usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
		t.Fatal(err)
	}
	id, result := trialConnect(t, m, peer)
	locked.Store(true)
	revoked := make(chan error, 1)
	go func() { revoked <- m.Revoke() }()
	var msg btvmv1.HostMessage
	if err := frame.Read(peer, &msg, MaxFrame, nil); err != nil || !msg.GetCommand().GetRevoke() || <-revoked != nil {
		t.Fatal("missing revocation", err)
	}
	if err := m.input(inputEvents(1, &usbvmv1.InputEvent{Type: 1, Code: 30, Value: 1})); err != nil || events == 0 || !m.KeyboardAvailable() {
		t.Fatal("admitted keyboard lost", err)
	}
	locked.Store(false)
	m.result(&btvmv1.Result{Id: id})
	if <-result != btvmv1.Error_ERROR_REJECTED {
		t.Fatal("late connection accepted")
	}
}

func TestNetworkTrialsBluetoothLossDuringConnection(t *testing.T) {
	host, peer := net.Pipe()
	defer host.Close()
	defer peer.Close()
	m := &Manager{conn: host, status: &btvmv1.Status{Ready: true, Adapter: true}}
	id, result := trialConnect(t, m, peer)
	updates := 0
	m.Changed = func() {
		updates++
		if m.State().Ready || len(m.waiting) != 0 {
			t.Error("notified before cleanup")
		}
	}
	m.disconnected()
	m.result(&btvmv1.Result{Id: id})
	m.disconnected()
	if updates != 1 || <-result != btvmv1.Error_ERROR_FAILED {
		t.Fatal("lost VM left a pending command or stale state")
	}
}

func TestNetworkTrialsBluetoothReturnsWhileStopRefused(t *testing.T) {
	dir := t.TempDir()
	var sums string
	for _, name := range []string{"vmlinuz", "initramfs.cpio"} {
		data := []byte(name)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var refused, created atomic.Bool
		m := &Manager{Config: Config{Name: "test", Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")}, Prepare: func(context.Context, sysvm.Account) error { return nil }, Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch args[0] {
			case "list":
				return []byte("test\n"), nil
			case "destroy":
				if !refused.Swap(true) {
					return nil, errors.New("stop refused")
				}
			case "create":
				created.Store(true)
				return nil, errors.New("no VM in test")
			}
			return nil, nil
		}}
		go m.Run(ctx)
		synctest.Wait()
		if !refused.Load() || created.Load() {
			t.Fatal("expected refused stop")
		}
		m.SetAdapter(true)
		synctest.Wait()
		if !created.Load() {
			t.Fatal("adapter return did not interrupt retry delay")
		}
	})
}
