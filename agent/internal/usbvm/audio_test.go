package usbvm

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// A sound card of the VM gets a socket of the session per direction, which
// goes with the card.
func TestAudioSockets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audio")
	m := &Manager{Passes: allPass, Config: Config{AudioSockets: dir, UID: os.Getuid()}}
	headset := &usbvmv1.Device{BusId: "1-3", Playback: true, Capture: true}
	speaker := &usbvmv1.Device{BusId: "1-4", Playback: true}
	m.set(true, []*usbvmv1.Device{headset, speaker})
	for _, name := range []string{"1-3.play.sock", "1-3.record.sock", "1-4.play.sock"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
			t.Fatalf("%s: %v, %v", name, info, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "1-4.record.sock")); err == nil {
		t.Fatal("a speaker without microphone records")
	}
	if s := m.Agent(); !s.Devices[0].Playback || !s.Devices[0].Capture || s.Devices[1].Capture {
		t.Fatalf("state %v", s)
	}
	// Without a VM to relay to, the session is hung up on.
	c, err := net.Dial("unix", filepath.Join(dir, "1-3.play.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("read %d: %v", n, err)
	}
	c.Close()
	m.set(true, []*usbvmv1.Device{speaker})
	if _, err := net.Dial("unix", filepath.Join(dir, "1-3.play.sock")); err == nil {
		t.Fatal("the socket of a card that left is open")
	}
	m.detachAll()
	if _, err := net.Dial("unix", filepath.Join(dir, "1-4.play.sock")); err == nil {
		t.Fatal("a socket is open after osixia-atoll-agent stopped")
	}
}
