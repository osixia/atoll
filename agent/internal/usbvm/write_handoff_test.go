package usbvm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

func TestExportHandoff(t *testing.T) {
	const bus = "1-2"
	for _, during := range []string{"before next part", "during first send", "during final send"} {
		t.Run(during, func(t *testing.T) {
			m := &Manager{Passes: allPass, Config: Config{Sockets: filepath.Join(t.TempDir(), "usb"), UID: os.Getuid()}, cid: 4}
			m.runs = func(pid int, domain string) bool { return pid == os.Getpid() && domain == "osixia-atoll-debian" }
			m.set(true, []*usbvmv1.Device{key()})
			w, err := m.NewWrite(refOf(m, bus), "")
			if err != nil {
				t.Fatal(err)
			}
			handoff := func() {
				t.Helper()
				if err := m.Attach(bus, "debian"); err != nil {
					t.Fatal(err)
				}
				m.Detach(bus)
				fresh, err := m.NewWrite(refOf(m, bus), "")
				if err != nil || fresh.held() != nil {
					t.Fatalf("new export after return: %v", err)
				}
			}
			sent, ack := 0, 0
			w.send = func(r *usbvmv1.WriteFile) (*usbvmv1.FileWritten, error) {
				sent++
				if during == "during first send" && sent == 1 || during == "during final send" && r.Last {
					handoff()
				}
				return &usbvmv1.FileWritten{Path: "sdb2/" + r.Name, DiskSequence: 1}, nil
			}
			w.OnWritten = func(n int) {
				ack += n
				if during == "before next part" && ack == MaxWrite {
					handoff()
				}
			}
			_, err = w.Write("export.bin", make([]byte, MaxWrite+1))
			wantSent, wantAck := 1, MaxWrite
			if during == "during first send" {
				wantAck = 0
			}
			if during == "during final send" {
				wantSent = 2
			}
			if !errors.Is(err, errHeld) || sent != wantSent || ack != wantAck {
				t.Fatalf("sent %d, acknowledged %d bytes: %v", sent, ack, err)
			}
		})
	}
}
