package gateway

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

func TestGuestFloodClosesOnlyItsChannel(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	g := &Gateway{}
	in := &instance{id: "abusive", conn: a, version: ProtocolVersion, offer: &gatewayv1.SendOffer{OfferId: 1}}
	done := make(chan error, 1)
	go func() { done <- g.readInstance(in) }()
	_ = b.SetWriteDeadline(time.Now().Add(3 * time.Second))
	n := 0
	for ; n < guestBurstFrames+2; n++ {
		if err := frame.Write(b, offerMessage(2, "a", 1), frame.MaxGuestAgentSize); err != nil {
			break
		}
	}
	if n > guestBurstFrames {
		t.Fatal("flood not bounded", n)
	}
	select {
	case err := <-done:
		if !errors.Is(err, errGuestFlood) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("flood not closed")
	}
	if err := g.takeGuest("other", 4096, 1, time.Now()); err != nil {
		t.Fatal("other guest affected", err)
	}
	if err := g.takeGuest("abusive", 0, 1, time.Now()); !errors.Is(err, errGuestFlood) {
		t.Fatal("reconnect replenished budget")
	}
}

func TestGuestBudgetBytesRefillAndBound(t *testing.T) {
	g := &Gateway{}
	now := time.Now()
	if err := g.takeGuest("one", guestBurstBytes, 1, now); err != nil {
		t.Fatal(err)
	}
	if err := g.takeGuest("one", 1, 0, now); !errors.Is(err, errGuestFlood) {
		t.Fatal("bytes unbounded")
	}
	if err := g.takeGuest("one", 4096, 1, now.Add(guestCooldown)); err != nil {
		t.Fatal("normal traffic cannot resume", err)
	}
	for i := 0; i < guestBurstFrames-1; i++ {
		if err := g.takeGuest("two", 100, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.takeGuest("two", 100, 1, now.Add(time.Second)); err != nil {
		t.Fatal("normal refill", err)
	}
}

// A violation keeps the islet away for guestCooldown; the end of the
// channel does not (ARCHITECTURE.md 7.1).
func TestViolationKeepsTheIsletAway(t *testing.T) {
	for name, c := range map[string]struct {
		write   func(net.Conn)
		blocked bool
	}{
		"unexpected message": {func(c net.Conn) { _ = frame.Write(c, hello, frame.MaxGuestAgentSize) }, true},
		"unknown field":      {func(c net.Conn) { _, _ = c.Write([]byte{0, 0, 0, 2, 0x12, 0}) }, true},
		"size out of bounds": {func(c net.Conn) { _, _ = c.Write([]byte{0, 0, 0x10, 1}) }, true},
		"bad offer name":     {func(c net.Conn) { _ = frame.Write(c, offerMessage(1, "a/b", 1), frame.MaxGuestAgentSize) }, true},
		"end of channel":     {func(c net.Conn) { c.Close() }, false},
	} {
		f, sock := start(t, uint32(os.Getuid()))
		f.connectUI(t, sock)
		guest := f.connected(t, "vm-v", ProtocolVersion)
		c.write(guest)
		if f.uiEvent(t).GetInstanceDisconnected() == nil {
			t.Fatalf("%s: still connected", name)
		}
		if got := f.g.blockedFor("vm-v", time.Now()) > 0; got != c.blocked {
			t.Errorf("%s: kept away %v", name, got)
		}
	}
}

func TestHandshakeViolationKeepsTheIsletAway(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.guest(t, "vm-h")
	send(t, guest, offerMessage(1, "a", 1))
	_ = guest.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := guest.Read(make([]byte, 1)); err == nil {
		t.Fatal("answered")
	}
	deadline := time.Now().Add(2 * time.Second)
	for f.g.blockedFor("vm-h", time.Now()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("not kept away")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d := f.g.blockedFor("vm-h", time.Now()); d > guestCooldown {
		t.Fatal("kept away too long", d)
	}
}

func TestBlockedIsletIsNotConnectedBeforeItsCooldown(t *testing.T) {
	g := &Gateway{pending: map[string]bool{"vm-b": true}, wake: make(chan struct{}, 1)}
	g.penalize("vm-b", time.Now())
	// The channel does not exist: a dial would fail at once; it must not
	// even be tried.
	g.serveInstance(context.Background(), "vm-b", filepath.Join(t.TempDir(), ChannelName))
	select {
	case <-g.wake:
		t.Fatal("woken before the cooldown")
	case <-time.After(scanInterval + 200*time.Millisecond):
	}
	if g.pending["vm-b"] {
		t.Fatal("still pending")
	}
}
