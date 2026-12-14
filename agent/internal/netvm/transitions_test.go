package netvm

import (
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	"net"
	"path/filepath"
	"testing"
)

func TestOldNetworkGenerationCannotSelectMedium(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	m := &Manager{loaded: true, port: a, config: &netvmv1.Config{Generation: 2}, status: &netvmv1.Status{Generation: 1, Uplink: &netvmv1.Uplink{}}}
	if m.Medium() != "" {
		t.Fatal("old medium authoritative")
	}
	m.status.Generation = 2
	if m.Medium() != Wired {
		t.Fatal("current medium not accepted")
	}
	m.port = nil
	if m.Medium() != "" {
		t.Fatal("disconnected medium authoritative")
	}
}
func TestNameChangePreservesMediumButRadioChangeInvalidatesIt(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb")}}
	m.load()
	m.port = a
	m.status = &netvmv1.Status{Generation: m.config.Generation, Uplink: &netvmv1.Uplink{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 {
			var msg netvmv1.HostMessage
			if frame.Read(b, &msg, MaxFrame, nil) != nil {
				return
			}
		}
	}()
	if err := m.SetHostname("changed-name"); err != nil {
		t.Fatal(err)
	}
	if m.Medium() != Wired {
		t.Fatal("name-only change cut the medium")
	}
	if err := m.SetWiFi(!m.config.WifiEnabled); err != nil {
		t.Fatal(err)
	}
	if m.Medium() != "" {
		t.Fatal("radio change retained old medium")
	}
	<-done
}
