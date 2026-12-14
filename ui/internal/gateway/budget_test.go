package gateway

import (
	"errors"
	"net"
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
