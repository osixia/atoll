package usbvm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// In an added session, a VM that never answered leaves the computer its
// keyboards and mice alone, a webcam it drove before taken from it, however
// long it fails; once it answered, nothing more.
func TestInputsMeanwhile(t *testing.T) {
	config := fakeImage(t, "usb")
	config.Controllers = []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}
	for name, taken := range map[string]bool{"never answered": false, "answered before": true} {
		t.Run(name, func(t *testing.T) {
			pciDevices = fakeBus(t)
			authorizedDefault = filepath.Join(t.TempDir(), "authorized_default")
			_ = os.WriteFile(authorizedDefault, []byte("1"), 0644)
			bus := filepath.Join(pciDevices, "0000:00:14.0", "usb1")
			webcam := filepath.Join(bus, "1-6")
			for _, f := range []string{"authorized", "1-6:1.0/authorized"} {
				_ = os.WriteFile(filepath.Join(webcam, f), []byte("1"), 0644)
			}
			keyboard := filepath.Join(bus, "1-1", "1-1.2", "1-1.2:1.0", "authorized")
			synctest.Test(t, func(t *testing.T) {
				m := &Manager{Passes: allPass, Config: config, InputsMeanwhile: true,
					Prepare: func(context.Context, sysvm.Account) error { return nil },
					Virsh:   func(context.Context, []byte, ...string) ([]byte, error) { return nil, errors.New("the VM stopped") }}
				m.taken.Store(taken)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan struct{})
				go func() { m.Run(ctx); close(done) }()
				time.Sleep(time.Hour)
				synctest.Wait()
				want := map[string]string{
					keyboard: "1",
					filepath.Join(bus, "1-1", "1-1:1.0", "authorized"):            "1",
					filepath.Join(bus, "1-1", "1-1.3", "1-1.3:1.0", "authorized"): "0",
					filepath.Join(webcam, "1-6:1.0", "authorized"):                "0",
					filepath.Join(bus, "interface_authorized_default"):            "0",
					filepath.Join(bus, "1-0:1.0", "authorized"):                   "1",
				}
				if taken {
					want = map[string]string{keyboard: "0"}
				}
				for path, value := range want {
					if got := read(path); got != value {
						t.Errorf("%s: %s, want %s", path, got, value)
					}
				}
				if got := read(authorizedDefault); got != "0" {
					t.Errorf("authorized_default %s", got)
				}
				// Plugged in while the VM still fails: the keyboard works.
				if !taken {
					_ = os.WriteFile(keyboard, []byte("0"), 0644)
					time.Sleep(keptRetry)
					synctest.Wait()
					if read(keyboard) != "1" {
						t.Error("a keyboard plugged in later waits")
					}
				}
				cancel()
				<-done
				_ = os.WriteFile(keyboard, []byte("0"), 0644)
				time.Sleep(time.Minute)
				if read(keyboard) != "0" {
					t.Error("authorized once stopped")
				}
			})
		})
	}
}

// The admission guard refused: the VM does not start, and is tried again.
func TestGuardTriedAgain(t *testing.T) {
	pciDevices = fakeBus(t)
	authorizedDefault = filepath.Join(t.TempDir(), "missing", "authorized_default")
	config := fakeImage(t, "usb")
	config.Controllers = []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}
	synctest.Test(t, func(t *testing.T) {
		created := false
		m := &Manager{Passes: allPass, Config: config,
			Prepare: func(context.Context, sysvm.Account) error { return nil },
			Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				created = created || args[0] == "create"
				return nil, errors.New("the VM stopped")
			}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { m.Run(ctx); close(done) }()
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if created {
			t.Fatal("started without its guard")
		}
		_ = os.MkdirAll(filepath.Dir(authorizedDefault), 0755)
		_ = os.WriteFile(authorizedDefault, []byte("1"), 0644)
		time.Sleep(2 * time.Minute)
		cancel()
		<-done
		if !created {
			t.Fatal("never tried again")
		}
	})
}
