package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

func TestURLRequiresOptInAndTicketBindsOperation(t *testing.T) {
	s, f := clipTest(t)
	s.dialURL = func(context.Context, string) (*net.UnixConn, func(), error) {
		t.Fatal("opened before authorization")
		return nil, nil, nil
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r := &agentv1.ClipboardSend{Source: "travail", Destination: "internet", OpenUrl: true}
	if _, err := s.prepare(context.Background(), r); err == nil {
		t.Fatal("opened without opt-in")
	}
	f.mu.Lock()
	reads := f.reads
	f.text = []byte("https://example.org/secret")
	f.mu.Unlock()
	if reads != 0 {
		t.Fatal("read before authorization")
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, OpenUrls: []string{"internet"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.inspect(context.Background(), &agentv1.ClipboardSend{Source: "travail"}); err != nil || !ok {
		t.Fatalf("inspection %v %v", ok, err)
	}
	ticket, err := s.prepare(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	r.Ticket = ticket
	r.OpenUrl = false
	if err := s.send(context.Background(), r); err == nil {
		t.Fatal("converted URL ticket to clipboard write")
	}
	r.OpenUrl = true
	if err := s.send(context.Background(), r); err == nil {
		t.Fatal("sent without connecting destination")
	}
	opened, released := 0, 0
	var peer *net.UnixConn
	s.dialURL = func(context.Context, string) (*net.UnixConn, func(), error) {
		opened++
		var c *net.UnixConn
		c, peer = clipPair(t)
		return c, func() { released++ }, nil
	}
	if err := s.connectURL(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := s.connectURL(context.Background(), r); err == nil {
		t.Fatal("connected twice")
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peer.Read(b[:]); err == nil {
		t.Fatal("revocation retained destination")
	}
	if opened != 1 || released != 1 {
		t.Fatal("reservation not released")
	}
	if err := s.send(context.Background(), r); err == nil {
		t.Fatal("sent revoked ticket")
	}
}

func TestURLSendOpensOnlyChosenDestinationAndConsumesTicket(t *testing.T) {
	s, f := clipTest(t)
	f.text = []byte("https://example.org/?private=yes")
	var released bool
	got := make(chan string, 1)
	s.dialURL = func(_ context.Context, id string) (*net.UnixConn, func(), error) {
		if id != "internet" {
			t.Error("wrong destination")
		}
		c, peer := clipPair(t)
		go func() {
			_ = peer.SetDeadline(time.Now().Add(time.Second))
			if frame.Write(peer, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Hello{Hello: &filesv1.Hello{ProtocolVersion: 1}}}, 64) != nil {
				return
			}
			var m filesv1.HostMessage
			if frame.Read(peer, &m, 64, nil) != nil || frame.Read(peer, &m, 9000, nil) != nil {
				return
			}
			got <- string(m.GetOpenUrl().Url)
			_ = frame.Write(peer, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Result{Result: &filesv1.Result{Complete: true}}}, 64)
		}()
		return c, func() { released = true }, nil
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, OpenUrls: []string{"internet"}}); err != nil {
		t.Fatal(err)
	}
	r := &agentv1.ClipboardSend{Source: "travail", Destination: "internet", OpenUrl: true}
	var err error
	r.Ticket, err = s.prepare(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.connectURL(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := s.send(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if !released || len(s.leases) != 0 {
		t.Fatal("opening retained a clipboard lease or files reservation")
	}
	if err := s.send(context.Background(), r); err == nil {
		t.Fatal("replayed ticket")
	}
	select {
	case b := <-got:
		if b != "https://example.org/?private=yes" {
			t.Fatal("altered address")
		}
	default:
		t.Fatal("missing address")
	}
}

func TestURLInspectionHonorsSourceRules(t *testing.T) {
	s, f := clipTest(t)
	for _, rules := range []*agentv1.FileSending{
		{}, {Enabled: true}, {Enabled: true, OpenUrls: []string{"internet"}, NoSend: []string{"travail"}},
	} {
		if err := s.setRules(rules); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.inspect(context.Background(), &agentv1.ClipboardSend{Source: "travail"}); err != nil || ok {
			t.Fatal("inspected forbidden source")
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reads != 0 {
		t.Fatal("forbidden inspection read contents")
	}
}

func TestURLAndFileTransfersSharePortExclusively(t *testing.T) {
	s, _ := testSends(t)
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	c, release, err := s.reserveURL(context.Background(), "internet")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, _, err := s.reserveURL(context.Background(), "internet"); err == nil {
		t.Fatal("reserved twice")
	}
	if err := s.send(offer("travail", "internet")); err == nil {
		t.Fatal("files crossed an occupied URL port")
	}
	if err := s.send(offer("internet", "travail")); err == nil {
		t.Fatal("files read an occupied URL port")
	}
	release()
	s.mu.Lock()
	s.sends = append(s.sends, &runningSend{state: &agentv1.FileSendState{Source: "travail", Destination: "internet"}})
	s.mu.Unlock()
	if _, _, err := s.reserveURL(context.Background(), "internet"); err == nil {
		t.Fatal("URL crossed an occupied file port")
	}
}

func TestURLRevocationDoesNotWaitForConnectingDestination(t *testing.T) {
	s, f := clipTest(t)
	f.text = []byte("https://example.org/private")
	entered := make(chan struct{})
	s.dialURL = func(ctx context.Context, _ string) (*net.UnixConn, func(), error) {
		close(entered)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, OpenUrls: []string{"internet"}}); err != nil {
		t.Fatal(err)
	}
	r := &agentv1.ClipboardSend{Source: "travail", Destination: "internet", OpenUrl: true}
	var err error
	r.Ticket, err = s.prepare(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.connectURL(context.Background(), r) }()
	<-entered
	revoked := make(chan error, 1)
	go func() { revoked <- s.setRules(&agentv1.FileSending{}) }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("connection prevented revocation")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("connection survived revocation")
		}
	case <-time.After(time.Second):
		t.Fatal("connection was not canceled")
	}
}
