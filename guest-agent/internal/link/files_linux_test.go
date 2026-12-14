package link

import (
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

func offer() *guestagentv1.SendOffer {
	return &guestagentv1.SendOffer{OfferId: 1, Name: "a", ItemCount: 1, FileCount: 1}
}

func TestOffersNeedVersion5(t *testing.T) {
	connected := make(chan bool, 1)
	s := &Session{OnConnected: func(c bool) { connected <- c }}
	if err := s.Offer(offer()); err != ErrUnavailable {
		t.Fatalf("offer without host: %v", err)
	}
	host(t, s, 4)
	<-connected
	if err := s.Offer(offer()); err != ErrUnavailable {
		t.Fatalf("offer to a version 4 host: %v", err)
	}
}

func TestOfferAndAnswers(t *testing.T) {
	connected := make(chan bool, 1)
	closed := make(chan uint32, 1)
	opened := make(chan bool, 1)
	s := &Session{OnConnected: func(c bool) { connected <- c },
		OnSendClosed: func(id uint32) { closed <- id }, OnFilesOpen: func() { opened <- true }}
	conn, _ := host(t, s, ProtocolVersion)
	<-connected
	go func() { _ = s.Offer(offer()) }()
	var m guestagentv1.GuestMessage
	if err := frame.Read(conn, &m, frame.MaxGuestAgentSize, nil); err != nil || m.GetSendOffer().GetOfferId() != 1 {
		t.Fatalf("%v %v", &m, err)
	}
	for _, out := range []*guestagentv1.HostMessage{
		{Message: &guestagentv1.HostMessage_FilesOpen{FilesOpen: &guestagentv1.FilesOpen{}}},
		{Message: &guestagentv1.HostMessage_SendClosed{SendClosed: &guestagentv1.SendClosed{OfferId: 1, Outcome: guestagentv1.SendClosed_OUTCOME_SENT}}},
	} {
		if err := frame.Write(conn, out, frame.MaxGuestAgentSize); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no FilesOpen")
	}
	select {
	case id := <-closed:
		if id != 1 {
			t.Fatalf("closed %d", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no SendClosed")
	}
}

func TestFilesMessagesNeedVersion5(t *testing.T) {
	s := &Session{OnConnected: func(bool) {}, OnFilesOpen: func() { t.Error("FilesOpen at version 4") }}
	conn, ended := host(t, s, 4)
	if err := frame.Write(conn, &guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_FilesOpen{FilesOpen: &guestagentv1.FilesOpen{}}}, frame.MaxGuestAgentSize); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err == nil {
		t.Fatal("accepted")
	}
}
