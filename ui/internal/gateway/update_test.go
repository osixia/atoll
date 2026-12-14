package gateway

import (
	"bytes"
	"os"
	"testing"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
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
