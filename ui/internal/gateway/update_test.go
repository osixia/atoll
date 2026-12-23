package gateway

import (
	"bytes"
	"net"
	"os"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

func TestUpdateCapabilityAndOldGuestAgentRemainDistinct(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.guest(t, "debian")
	cap := &updatev1.Capability{System: "linux", Architecture: "amd64", Sequence: 2, Sha256: bytes.Repeat([]byte{1}, 32), UpdaterProtocol: 1, HealthPending: true}
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: 6, Update: cap}}})
	receive(t, guest)
	connected := f.uiEvent(t).GetInstanceConnected()
	if connected.GetInstanceId() != "debian" || connected.GetUpdate().GetSequence() != 2 || !connected.GetUpdate().GetHealthPending() {
		t.Fatal("missing checked capability")
	}
	cap.HealthPending = false
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Update{Update: cap}})
	update := f.uiEvent(t).GetUpdate()
	if update.GetInstanceId() != "debian" || update.GetCapability().GetHealthPending() {
		t.Fatal("missing health confirmation")
	}
	bad := &updatev1.Capability{System: "../windows", Architecture: "amd64", Sequence: 1, Sha256: make([]byte, 32), UpdaterProtocol: 1}
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Update{Update: bad}})
	if f.uiEvent(t).GetInstanceDisconnected().GetInstanceId() != "debian" {
		t.Fatal("invalid capability accepted")
	}
}

// An islet whose update mechanism is newer than this computer keeps its
// channel and all it does (ARCHITECTURE.md 13.1).
func TestUnknownUpdateMechanismKeepsTheChannel(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	f.setScreens(t, "debian", 2)
	f.uiSend(t, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_Regional{Regional: &guestagentv1.Regional{KeyboardLayout: "fr", TimeZone: "Europe/Paris"}}})
	guest := f.guest(t, "debian")
	cap := &updatev1.Capability{System: "linux", Architecture: "amd64", Sequence: 2, Sha256: bytes.Repeat([]byte{1}, 32), UpdaterProtocol: 2}
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: ProtocolVersion, Update: cap}}})
	var welcome, screens, keyboard, clock bool
	for !welcome || !screens || !keyboard || !clock {
		_ = guest.SetReadDeadline(time.Now().Add(5 * time.Second))
		var m guestagentv1.HostMessage
		if err := frame.Read(guest, &m, frame.MaxGuestAgentSize, nil); err != nil {
			t.Fatal(err, welcome, screens, keyboard, clock)
		}
		welcome = welcome || m.GetWelcome().GetProtocolVersion() == ProtocolVersion
		screens = screens || m.GetScreens().GetCount() == 2
		keyboard = keyboard || m.GetRegional().GetKeyboardLayout() == "fr"
		clock = clock || m.GetClock().GetUnixMillis() != 0
	}
	if got := f.uiEvent(t).GetInstanceConnected().GetUpdate().GetUpdaterProtocol(); got != 2 {
		t.Fatal("mechanism not told", got)
	}
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Update{Update: cap}})
	if got := f.uiEvent(t).GetUpdate().GetCapability().GetUpdaterProtocol(); got != 2 {
		t.Fatal("announcement not told", got)
	}
	send(t, guest, offerMessage(7, "facture.pdf", 1))
	if got := f.uiEvent(t).GetSendOffer().GetOfferId(); got != 7 {
		t.Fatal("offer lost", got)
	}
	cap.UpdaterProtocol = 256
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Update{Update: cap}})
	if f.uiEvent(t).GetInstanceDisconnected().GetInstanceId() != "debian" {
		t.Fatal("mechanism out of bounds accepted")
	}
}

func TestInvalidUpdateMechanismRefusedAtHello(t *testing.T) {
	for _, protocol := range []uint32{0, 256} {
		client, server := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- (&Gateway{}).handshake(&instance{id: "vm-1", conn: server}) }()
		send(t, client, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: ProtocolVersion,
			Update: &updatev1.Capability{System: "linux", Architecture: "amd64", Sequence: 1, Sha256: make([]byte, 32), UpdaterProtocol: protocol}}}})
		if err := <-done; err == nil {
			t.Fatal("accepted mechanism", protocol)
		}
		client.Close()
		server.Close()
	}
}
