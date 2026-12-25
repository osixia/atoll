package gateway

import (
	"os"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

// The keyboard of the interface is kept for the guest agents to come; one
// that does not hold is refused and changes nothing.
func TestRegionalKeptAndChecked(t *testing.T) {
	g := &Gateway{instances: map[string]*instance{}}
	if err := g.setRegional(&guestagentv1.Regional{KeyboardLayout: "fr", KeyboardVariant: "bepo"}); err != nil {
		t.Fatal(err)
	}
	if err := g.setRegional(&guestagentv1.Regional{KeyboardLayout: "fr'); x", KeyboardVariant: ""}); err == nil {
		t.Fatal("accepted")
	}
	if g.regional.GetKeyboardLayout() != "fr" || g.regional.GetKeyboardVariant() != "bepo" {
		t.Fatalf("kept %v", g.regional)
	}
}

// The time of the computer reaches a guest agent at its connection, again when
// the interface tells it resumes and when the clock of the computer is set; an
// older one gets none.
func TestClockAtConnectionAndResume(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.guest(t, "internet")
	send(t, guest, hello)
	clock := func() int64 {
		t.Helper()
		for {
			_ = guest.SetReadDeadline(time.Now().Add(5 * time.Second))
			var m guestagentv1.HostMessage
			if err := frame.Read(guest, &m, frame.MaxGuestAgentSize, nil); err != nil {
				t.Fatal(err)
			}
			if c := m.GetClock(); c != nil {
				return c.GetUnixMillis()
			}
		}
	}
	if ms := clock(); time.Since(time.UnixMilli(ms)).Abs() > time.Minute {
		t.Fatalf("time at connection %d", ms)
	}
	if f.uiEvent(t).GetInstanceConnected().GetInstanceId() != "internet" {
		t.Fatal("not connected")
	}
	f.uiSend(t, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_Resumed{Resumed: &gatewayv1.Resumed{InstanceId: "internet"}}})
	if ms := clock(); time.Since(time.UnixMilli(ms)).Abs() > time.Minute {
		t.Fatalf("time at resume %d", ms)
	}
	changed := make(chan struct{}, 1)
	changed <- struct{}{}
	close(changed)
	f.g.followClock(changed)
	if ms := clock(); time.Since(time.UnixMilli(ms)).Abs() > time.Minute {
		t.Fatalf("time once the clock is set %d", ms)
	}
	old := f.connected(t, "debian", 7)
	f.uiSend(t, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_Resumed{Resumed: &gatewayv1.Resumed{InstanceId: "debian"}}})
	again := make(chan struct{}, 1)
	again <- struct{}{}
	close(again)
	f.g.followClock(again)
	_ = old.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var m guestagentv1.HostMessage
	if err := frame.Read(old, &m, frame.MaxGuestAgentSize, nil); err == nil && m.GetClock() != nil {
		t.Fatal("a version 7 guest agent got the time")
	}
}
