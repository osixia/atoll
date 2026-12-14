package gateway

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
	"github.com/osixia/atoll/ui/internal/seqpacket"
)

func TestSharingInitialStateAndChangesReachGuest(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.guest(t, "internet")
	send(t, guest, hello)
	receive(t, guest) // Welcome; initial sharing is the next message.
	var read func(c net.Conn) *guestagentv1.HostMessage
	read = func(c net.Conn) *guestagentv1.HostMessage {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var m guestagentv1.HostMessage
		if err := frame.Read(c, &m, frame.MaxGuestAgentSize, nil); err != nil {
			t.Fatal(err)
		}
		if m.GetClock() != nil {
			return read(c)
		}
		return &m
	}
	if m := read(guest); m.GetSharing() == nil || m.GetSharing().Available {
		t.Fatalf("initial flag %v", m)
	}
	f.uiEvent(t)
	for _, available := range []bool{true, false} {
		if err := seqpacket.Write(f.ui, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_Sharing{Sharing: &guestagentv1.Sharing{Available: available}}}); err != nil {
			t.Fatal(err)
		}
		if m := read(guest); m.GetSharing() == nil || m.GetSharing().Available != available {
			t.Fatalf("flag %v", m)
		}
	}
}
