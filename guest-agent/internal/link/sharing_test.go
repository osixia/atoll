package link

import (
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

func TestSharingResetsAtConnectionAndDisconnect(t *testing.T) {
	got := make(chan bool, 4)
	s := &Session{OnConnected: func(bool) {}, OnSharing: func(v bool) { got <- v }}
	conn, ended := host(t, s, 7)
	if v := <-got; v {
		t.Fatal("visible before host state")
	}
	if err := frame.Write(conn, &guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Sharing{Sharing: &guestagentv1.Sharing{Available: true}}}, frame.MaxGuestAgentSize); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-got:
		if !v {
			t.Fatal("not enabled")
		}
	case <-time.After(time.Second):
		t.Fatal("no update")
	}
	conn.Close()
	<-ended
	if v := <-got; v {
		t.Fatal("visible after disconnect")
	}
}

func TestOldProtocolRejectsSharing(t *testing.T) {
	s := &Session{OnSharing: func(bool) { t.Fatal("called at version 6") }}
	if err := s.handle(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Sharing{Sharing: &guestagentv1.Sharing{Available: true}}}, 6); err == nil {
		t.Fatal("accepted new message on old protocol")
	}
}
