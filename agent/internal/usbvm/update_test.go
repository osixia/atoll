package usbvm

import (
	"strings"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

func TestWriteUpdate(t *testing.T) {
	const dir = "osixia-atoll-1.0-abcdef0123456789"
	const image = "uki/osixia-atoll-1.0-a.efi"
	for _, tc := range []string{"success", "partition", "path", "removed", "folder"} {
		t.Run(tc, func(t *testing.T) {
			held := false
			sent := 0
			send := func(r *usbvmv1.WriteFile) (*usbvmv1.FileWritten, error) {
				sent++
				if r.NewDir != (sent == 1) || r.Dir != dir {
					t.Fatal("wrong folder")
				}
				path := "part/" + dir + "/" + r.Name
				switch tc {
				case "partition":
					if sent > 1 {
						path = "other/" + dir + "/" + r.Name
					}
				case "folder":
					path = "part/other/" + r.Name
				case "path":
					path = "part/" + dir + "/uki/manifest.sig"
				case "removed":
					held = true
				}
				return &usbvmv1.FileWritten{Path: path}, nil
			}
			w, err := NewWrite(send, func() error {
				if held {
					return errHeld
				}
				return nil
			}, "1-2", dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"other.csr", "uki/../x", "uki/osixia-atoll-2.0-a.efi", "repo/objects/ab/" + strings.Repeat("a", 61) + ".filez"} {
				if _, err := w.Write(name, []byte("x")); err == nil || sent != 0 {
					t.Fatal(name)
				}
			}
			ack := 0
			w.OnWritten = func(n int) { ack += n }
			_, err = w.Write(image, make([]byte, MaxWrite+1))
			want := map[string]int{"partition": MaxWrite, "success": MaxWrite + 1}[tc]
			if ack != want {
				t.Fatalf("acknowledged %d, want %d", ack, want)
			}
			if tc != "success" {
				if err == nil {
					t.Fatal("bad answer accepted")
				}
				return
			}
			if err != nil || w.Dir() != "part/"+dir {
				t.Fatal(w.Dir(), err)
			}
			if _, err := w.Write(UpdateManifest, []byte("manifest")); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(image, []byte("x")); err == nil {
				t.Fatal("write after manifest")
			}
		})
	}
}

func TestCanWriteUpdate(t *testing.T) {
	const bus = "1-2"
	d := &usbvmv1.Device{BusId: bus, Interfaces: []*usbvmv1.Interface{{Class: 8}}}
	m := Manager{Passes: allPass, devices: []*usbvmv1.Device{d}, cid: 4}
	if m.CanWriteUpdate(refOf(&m, bus)) {
		t.Fatal("disconnected")
	}
	m.connected = true
	if !m.CanWriteUpdate(refOf(&m, bus)) || m.CanWriteUpdate(refOf(&m, "2-1")) {
		t.Fatal("wrong bus")
	}
	d.Interfaces = nil
	if m.CanWriteUpdate(refOf(&m, bus)) {
		t.Fatal("not storage")
	}
	d.DeviceClass = 8
	if !m.CanWriteUpdate(refOf(&m, bus)) {
		t.Fatal("storage")
	}
	w, err := m.NewWrite(refOf(&m, bus), "osixia-atoll-1.0-abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	m.cid++
	if w.held() == nil {
		t.Fatal("VM restarted")
	}
}
