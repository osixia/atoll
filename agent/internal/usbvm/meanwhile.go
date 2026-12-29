package usbvm

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"time"
)

// inputsMeanwhile leaves the computer, in an added session, the keyboards,
// mice and hubs of the controllers of the VM, and nothing else of them,
// while the VM has never answered since it was asked to hold them
// (InputsMeanwhile): a key or a webcam the computer drove before is taken
// from it, as the VM would. It ends at the first answer of the VM: one that
// fails later leaves nothing to the computer (ARCHITECTURE.md 11.6.1,
// « Défaillance »).
func (m *Manager) inputsMeanwhile(ctx context.Context) {
	admissionGeneration.Lock()
	epoch := admissionGeneration.epoch
	admissionGeneration.Unlock()
	for {
		admissionGeneration.Lock()
		// The computer taking its USB back, or a new capture, came first.
		if ctx.Err() != nil || m.taken.Load() || admissionGeneration.epoch != epoch {
			admissionGeneration.Unlock()
			return
		}
		for _, c := range m.Config.Controllers {
			limitToInputs(c)
		}
		admissionGeneration.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(keptRetry):
		}
	}
}

// limitToInputs authorizes the HID and hub interfaces behind the controller
// c, and no other. The caller holds admissionGeneration.
func limitToInputs(c Controller) {
	buses, _ := filepath.Glob(filepath.Join(pciDevices, c.String(), "usb*"))
	for _, bus := range buses {
		restricted := restrictBus(bus)
		// Twice: a device authorized shows its interfaces then.
		for range 2 {
			_ = filepath.WalkDir(bus, func(path string, d fs.DirEntry, err error) error {
				if err != nil || path == bus || !d.IsDir() {
					return nil
				}
				name, authorized := filepath.Base(path), filepath.Join(path, "authorized")
				device, _, isInterface := strings.Cut(name, ":")
				switch {
				case isInterface && (ValidBusID(device) || strings.HasSuffix(device, "-0")):
					class := read(filepath.Join(path, "bInterfaceClass"))
					input := class == "03" || class == "09"
					switch now := read(authorized); {
					case input && now == "0" && restricted:
						write(authorized, "1")
						write(driversProbe, name)
					case !input && now == "1":
						write(authorized, "0")
					}
					return filepath.SkipDir
				case ValidBusID(name):
					if restricted && read(authorized) == "0" {
						write(authorized, "1")
					}
					return nil
				default:
					return filepath.SkipDir
				}
			})
		}
	}
}
