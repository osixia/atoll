package gateway

import (
	"bytes"
	"net"
	"os"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
	"github.com/osixia/atoll/ui/internal/seqpacket"
)

func offerMessage(id uint32, name string, files uint32) *guestagentv1.GuestMessage {
	return &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_SendOffer{SendOffer: &guestagentv1.SendOffer{
		OfferId: id, Name: name, ItemCount: 1, FileCount: files, TotalSize: 10, Skipped: 2}}}
}

func (f *fixture) uiSend(t *testing.T, m *gatewayv1.UiMessage) {
	t.Helper()
	if err := seqpacket.Write(f.ui, m); err != nil {
		t.Fatal(err)
	}
}

// connected starts a guest of version and waits for the interface to learn it.
func (f *fixture) connected(t *testing.T, id string, version uint32) net.Conn {
	t.Helper()
	guest := f.guest(t, id)
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: version}}})
	receive(t, guest)
	if f.uiEvent(t).GetInstanceConnected().GetInstanceId() != id {
		t.Fatal("not connected")
	}
	return guest
}

func TestOfferReachesTheInterfaceOnce(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.connected(t, "internet", ProtocolVersion)
	send(t, guest, offerMessage(7, "facture.pdf", 1))
	o := f.uiEvent(t).GetSendOffer()
	if o.GetInstanceId() != "internet" || o.GetOfferId() != 7 || o.GetName() != "facture.pdf" || o.GetSkipped() != 2 || o.GetTooLarge() {
		t.Fatalf("offer %v", o)
	}
	// A second offer while the first is open is ignored. The gateway reads
	// the guest and the interface apart: the update capability sent after
	// it, which reaches the interface, tells that the offer was read before
	// the first one is closed below.
	send(t, guest, offerMessage(8, "autre.pdf", 1))
	send(t, guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Update{Update: &updatev1.Capability{
		System: "linux", Architecture: "amd64", Sequence: 1, Sha256: bytes.Repeat([]byte{1}, 32), UpdaterProtocol: 1}}})
	if m := f.uiEvent(t); m.GetUpdate() == nil {
		t.Fatalf("second offer not ignored: %v", m)
	}
	// Opening the port and closing the offer reach the guest agent.
	f.uiSend(t, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_OpenFiles{OpenFiles: &gatewayv1.OpenFiles{InstanceId: "internet"}}})
	if receive(t, guest).GetFilesOpen() == nil {
		t.Fatal("no FilesOpen")
	}
	f.uiSend(t, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_CloseOffer{CloseOffer: &gatewayv1.CloseOffer{InstanceId: "internet", OfferId: 9}}})
	f.uiSend(t, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_CloseOffer{CloseOffer: &gatewayv1.CloseOffer{InstanceId: "internet", OfferId: 7, Sent: true}}})
	closed := receive(t, guest).GetSendClosed()
	if closed.GetOfferId() != 7 || closed.GetOutcome() != guestagentv1.SendClosed_OUTCOME_SENT {
		t.Fatalf("closed %v", closed)
	}
	// A new offer is taken again.
	send(t, guest, offerMessage(10, "suite.pdf", 1))
	if m := f.uiEvent(t); m.GetSendOffer().GetOfferId() != 10 {
		t.Fatalf("next offer %v", m)
	}
}

func TestOfferTooLarge(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.connected(t, "internet", ProtocolVersion)
	send(t, guest, offerMessage(1, "énorme", files.MaxEntries+1))
	if o := f.uiEvent(t).GetSendOffer(); !o.GetTooLarge() {
		t.Fatalf("offer %v", o)
	}
}

func TestBadOffersCloseTheChannel(t *testing.T) {
	for name, m := range map[string]*guestagentv1.GuestMessage{
		"no identifier": offerMessage(0, "a", 1),
		"bad name":      offerMessage(1, "a/b", 1),
		"bidi name":     offerMessage(1, "a\u202eb", 1),
	} {
		f, sock := start(t, uint32(os.Getuid()))
		f.connectUI(t, sock)
		guest := f.connected(t, "internet", ProtocolVersion)
		send(t, guest, m)
		if f.uiEvent(t).GetInstanceDisconnected() == nil {
			t.Errorf("%s: still connected", name)
		}
	}
}

func TestOlderGuestAgentHasNoOffers(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.connected(t, "debian", 4)
	f.uiSend(t, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_OpenFiles{OpenFiles: &gatewayv1.OpenFiles{InstanceId: "debian"}}})
	_ = guest.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var m guestagentv1.HostMessage
	if err := frame.Read(guest, &m, frame.MaxGuestAgentSize, nil); err == nil {
		t.Fatalf("a version 4 guest agent received %v", &m)
	}
	send(t, guest, offerMessage(1, "a", 1))
	if f.uiEvent(t).GetInstanceDisconnected() == nil {
		t.Fatal("offer of a version 4 guest agent accepted")
	}
}

// Nothing waits for an interface (ARCHITECTURE.md 7.1): without one, an
// offer ends at once; one that goes ends its open offer.
func TestOfferWithoutInterfaceEndsAtOnce(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	guest := f.guest(t, "internet")
	send(t, guest, hello)
	receive(t, guest)
	send(t, guest, offerMessage(3, "a.pdf", 1))
	if closed := receive(t, guest).GetSendClosed(); closed.GetOfferId() != 3 || closed.GetOutcome() != guestagentv1.SendClosed_OUTCOME_NOT_SENT {
		t.Fatalf("offer without interface %v", closed)
	}
	f.connectUI(t, sock)
	if f.uiEvent(t).GetInstanceConnected().GetInstanceId() != "internet" {
		t.Fatal("not connected")
	}
	send(t, guest, offerMessage(4, "b.pdf", 1))
	if o := f.uiEvent(t).GetSendOffer(); o.GetOfferId() != 4 {
		t.Fatalf("offer %v", o)
	}
	// The interface goes: the offer ends, and nothing more is to be sent.
	f.ui.Close()
	closed := receive(t, guest).GetSendClosed()
	if closed.GetOfferId() != 4 || closed.GetOutcome() != guestagentv1.SendClosed_OUTCOME_NOT_SENT {
		t.Fatalf("offer after the interface went %v", closed)
	}
	// A new interface does not learn it.
	f.connectUI(t, sock)
	if f.uiEvent(t).GetInstanceConnected().GetInstanceId() != "internet" {
		t.Fatal("not connected again")
	}
	_ = f.ui.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var m gatewayv1.GatewayMessage
	if err := seqpacket.Read(f.ui, &m); err == nil {
		t.Fatalf("the new interface learned %v", &m)
	}
}
