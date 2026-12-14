package link

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

func screens(count uint32) *guestagentv1.HostMessage {
	return &guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Screens{Screens: &guestagentv1.Screens{Count: count}}}
}

// host answers the Hello of a session over a pipe with a welcome of this
// version, and gives what serve returned.
func host(t *testing.T, s *Session, version uint32) (net.Conn, chan error) {
	t.Helper()
	agent, hostEnd := net.Pipe()
	t.Cleanup(func() { agent.Close(); hostEnd.Close() })
	ended := make(chan error, 1)
	go func() { ended <- s.serve(agent) }()
	_ = hostEnd.SetDeadline(time.Now().Add(5 * time.Second))
	var hello guestagentv1.GuestMessage
	if err := frame.Read(hostEnd, &hello, frame.MaxGuestAgentSize, nil); err != nil {
		t.Fatal(err)
	}
	if hello.GetHello().GetProtocolVersion() != ProtocolVersion {
		t.Fatalf("hello %v", &hello)
	}
	welcome := &guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Welcome{Welcome: &guestagentv1.Welcome{ProtocolVersion: version}}}
	if err := frame.Write(hostEnd, welcome, frame.MaxGuestAgentSize); err != nil {
		t.Fatal(err)
	}
	return hostEnd, ended
}

func TestScreensReachTheSession(t *testing.T) {
	got := make(chan int, 2)
	s := &Session{OnConnected: func(bool) {}, OnScreens: func(n int) { got <- n }}
	conn, _ := host(t, s, ProtocolVersion)
	for _, n := range []uint32{2, 1} {
		if err := frame.Write(conn, screens(n), frame.MaxGuestAgentSize); err != nil {
			t.Fatal(err)
		}
		select {
		case c := <-got:
			if c != int(n) {
				t.Fatalf("%d screens, not %d", c, n)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no screens")
		}
	}
}

func TestOlderHostIsAccepted(t *testing.T) {
	connected := make(chan bool, 1)
	s := &Session{OnConnected: func(c bool) { connected <- c }}
	host(t, s, minProtocolVersion)
	select {
	case <-connected:
	case <-time.After(5 * time.Second):
		t.Fatal("refused an older host")
	}
}

func TestUnexpectedVersionsAndCountsEndTheSession(t *testing.T) {
	for _, version := range []uint32{minProtocolVersion - 1, ProtocolVersion + 1} {
		_, ended := host(t, &Session{OnConnected: func(bool) {}}, version)
		if err := <-ended; err == nil {
			t.Fatalf("accepted version %d", version)
		}
	}
	for _, count := range []uint32{0, maxScreens + 1} {
		called := false
		s := &Session{OnConnected: func(bool) {}, OnScreens: func(int) { called = true }}
		conn, ended := host(t, s, ProtocolVersion)
		if err := frame.Write(conn, screens(count), frame.MaxGuestAgentSize); err != nil {
			t.Fatal(err)
		}
		if err := <-ended; err == nil || called {
			t.Fatalf("accepted %d screens", count)
		}
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	(&Session{}).Run(ctx)
}
