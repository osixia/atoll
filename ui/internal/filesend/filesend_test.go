package filesend

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

type fakeGateway struct {
	closed []string // "source offer sent"
	opened []string
}

func (g *fakeGateway) CloseOffer(id string, offer uint32, sent bool) {
	s := "not sent"
	if sent {
		s = "sent"
	}
	g.closed = append(g.closed, id+" "+string(rune('0'+offer))+" "+s)
}
func (g *fakeGateway) OpenFiles(id string) { g.opened = append(g.opened, id) }

type fakeAgent struct {
	sends    []*agentv1.FileSend
	err      error
	canceled []string
	// during runs while osixia-atoll-agent answers, before err.
	during func()
}

func (a *fakeAgent) SendFiles(_ context.Context, s *agentv1.FileSend) error {
	a.sends = append(a.sends, s)
	if a.during != nil {
		a.during()
	}
	return a.err
}
func (a *fakeAgent) CancelSend(_ context.Context, source string, _ uint32) error {
	a.canceled = append(a.canceled, source)
	return nil
}

func setup() (*Coordinator, *fakeGateway, *fakeAgent, *int) {
	g, a := &fakeGateway{}, &fakeAgent{}
	changes := 0
	c := &Coordinator{Gateway: g, Agent: a, Changed: func() { changes++ },
		Shown: func(id string) bool { return id != "hidden" },
		Name:  func(id string) string { return map[string]string{"internet": "Internet : web"}[id] }}
	return c, g, a, &changes
}

func offer(id string, n uint32) *gatewayv1.SendOffer {
	return &gatewayv1.SendOffer{InstanceId: id, OfferId: n, Name: "facture.pdf", ItemCount: 1, FileCount: 1, TotalSize: 10}
}

func TestOfferOfAHiddenIsletIsRefused(t *testing.T) {
	c, g, _, _ := setup()
	c.Offer(offer("hidden", 1))
	if len(c.Offers()) != 0 || len(g.closed) != 1 || g.closed[0] != "hidden 1 not sent" {
		t.Fatalf("offers %v closed %v", c.Offers(), g.closed)
	}
}

func TestHidingChooserDeclinesOnlyUnchosenOffer(t *testing.T) {
	c, g, _, _ := setup()
	c.Offer(offer("internet", 1))
	if err := c.Accept(context.Background(), "internet", "travail", 1, nil); err != nil {
		t.Fatal(err)
	}
	c.Offer(offer("perso", 2))
	c.DeclineUnchosen("internet", 1)
	if len(c.Offers()) != 2 || len(g.closed) != 0 {
		t.Fatalf("running send was affected: %+v %v", c.Offers(), g.closed)
	}
	c.DeclineUnchosen("perso", 2)
	remaining := c.Offers()
	if len(remaining) != 1 || remaining[0].Source != "internet" || remaining[0].Destination != "travail" {
		t.Fatalf("remaining: %+v", remaining)
	}
	if len(g.closed) != 1 || g.closed[0] != "perso 2 not sent" {
		t.Fatalf("closed offers: %v", g.closed)
	}
	c.DeclineUnchosen("perso", 2)
	if len(g.closed) != 1 {
		t.Fatal("abandoned offer closed twice")
	}
}

func TestHidingChooserKeepsDestinationOpening(t *testing.T) {
	c, g, _, _ := setup()
	c.Offer(offer("internet", 1))
	opening, proceed := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- c.Accept(context.Background(), "internet", "travail", 1, func(ctx context.Context) error {
			close(opening)
			select {
			case <-proceed:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	<-opening
	c.DeclineUnchosen("internet", 1)
	remaining := c.Offers()
	if len(remaining) != 1 || remaining[0].Opening != "travail" {
		t.Fatalf("opening disappeared: %+v", remaining)
	}
	close(proceed)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(g.closed) != 0 {
		t.Fatalf("opening canceled by hiding the chooser: %v", g.closed)
	}
}

func TestAcceptAndFollow(t *testing.T) {
	c, g, a, changes := setup()
	var receipts []bool
	c.Ended = func(_, _ string, sent bool) { receipts = append(receipts, sent) }
	c.Offer(offer("internet", 3))
	if err := c.Accept(context.Background(), "internet", "travail", 1, nil); err != nil {
		t.Fatal(err)
	}
	if len(a.sends) != 1 || a.sends[0].SourceName != "Reçu de Internet _ web" || a.sends[0].Destination != "travail" {
		t.Fatalf("send %v", a.sends)
	}
	if len(g.opened) != 2 || g.opened[0] != "internet" || g.opened[1] != "travail" {
		t.Fatalf("opened %v", g.opened)
	}
	if err := c.Accept(context.Background(), "internet", "perso", 1, nil); err == nil {
		t.Fatal("accepted twice")
	}
	// A gateway that sends the open offer again changes nothing.
	c.Offer(offer("internet", 3))
	running := &agentv1.FileSendState{Source: "internet", Destination: "travail", OfferId: 3, Bytes: 4}
	c.Update([]*agentv1.FileSendState{running})
	if o := c.Offers()[0]; o.Bytes != 4 || o.Outcome != "" || len(g.closed) != 0 {
		t.Fatalf("%+v %v", o, g.closed)
	}
	running.Outcome, running.Renamed = agentv1.FileSendState_OUTCOME_SENT, 1
	before := *changes
	c.Update([]*agentv1.FileSendState{running})
	if o := c.Offers()[0]; o.Outcome != Sent || o.Renamed != 1 || *changes == before {
		t.Fatalf("%+v", o)
	}
	if len(g.closed) != 1 || g.closed[0] != "internet 3 sent" {
		t.Fatalf("closed %v", g.closed)
	}
	// Closed once only.
	c.Update([]*agentv1.FileSendState{running})
	if len(g.closed) != 1 {
		t.Fatalf("closed again %v", g.closed)
	}
	if len(receipts) != 1 || !receipts[0] {
		t.Fatalf("success callback: %v", receipts)
	}
	c.Dismiss("internet")
	if len(c.Offers()) != 0 {
		t.Fatal("not dismissed")
	}
}

func TestRefusedByTheAgent(t *testing.T) {
	c, g, a, _ := setup()
	var ended []string
	c.Ended = func(source, destination string, sent bool) {
		if sent {
			t.Fatal("refused transfer reported as received")
		}
		ended = append(ended, source+" "+destination)
	}
	c.Offer(offer("internet", 3))
	a.err = errors.New("fermé")
	if err := c.Accept(context.Background(), "internet", "travail", 1, nil); err == nil {
		t.Fatal("accepted")
	}
	if o := c.Offers()[0]; o.Destination != "" || o.Problem != "fermé" || len(ended) != 1 || ended[0] != "internet travail" || len(g.opened) != 0 {
		t.Fatalf("%+v %v", o, g.opened)
	}
	// The person may still choose another one, or decline.
	c.Decline("internet", 1)
	if len(c.Offers()) != 0 || g.closed[0] != "internet 3 not sent" {
		t.Fatalf("%v", g.closed)
	}
}

func TestUnknownToTheAgentFails(t *testing.T) {
	c, g, _, _ := setup()
	c.Offer(offer("internet", 3))
	_ = c.Accept(context.Background(), "internet", "travail", 1, nil)
	c.Update(nil)
	// Kept open for another try, closed once the view is.
	if o := c.Offers()[0]; o.Outcome != Failed || !o.Retry || len(g.closed) != 0 {
		t.Fatalf("%+v %v", o, g.closed)
	}
	c.Dismiss("internet")
	if len(c.Offers()) != 0 || len(g.closed) != 1 || g.closed[0] != "internet 3 not sent" {
		t.Fatalf("%v", g.closed)
	}
}

func TestRetryAfterAFailure(t *testing.T) {
	c, g, a, _ := setup()
	var ended []bool
	c.Ended = func(_, _ string, sent bool) { ended = append(ended, sent) }
	c.Offer(offer("internet", 3))
	if err := c.Accept(context.Background(), "internet", "travail", 1, nil); err != nil {
		t.Fatal(err)
	}
	first := &agentv1.FileSendState{Source: "internet", Destination: "travail", OfferId: 3, Bytes: 4,
		Outcome: agentv1.FileSendState_OUTCOME_DESTINATION_FAILED}
	c.Update([]*agentv1.FileSendState{first})
	if o := c.Offers()[0]; o.Outcome != DestinationFailed || !o.Retry || len(g.closed) != 0 || len(ended) != 1 || ended[0] {
		t.Fatalf("%+v %v %v", o, g.closed, ended)
	}
	destination, _, err := c.Retry("internet", 1)
	if err != nil || destination != "travail" {
		t.Fatalf("%q %v", destination, err)
	}
	if o := c.Offers()[0]; o.Destination != "" || o.Outcome != "" || o.Retry || o.Bytes != 0 {
		t.Fatalf("not reset: %+v", o)
	}
	if _, _, err := c.Retry("internet", 1); err == nil {
		t.Fatal("retried twice")
	}
	if err := c.Accept(context.Background(), "internet", destination, 1, nil); err != nil {
		t.Fatal(err)
	}
	if len(a.sends) != 2 || a.sends[1].OfferId != 3 {
		t.Fatalf("sends %v", a.sends)
	}
	// osixia-atoll-agent still lists the first try, before the new one: the new one
	// is followed.
	second := &agentv1.FileSendState{Source: "internet", Destination: "travail", OfferId: 3, Bytes: 2}
	c.Update([]*agentv1.FileSendState{first, second})
	if o := c.Offers()[0]; o.Outcome != "" || o.Bytes != 2 {
		t.Fatalf("old try followed: %+v", o)
	}
	second.Outcome = agentv1.FileSendState_OUTCOME_SENT
	c.Update([]*agentv1.FileSendState{first, second})
	if o := c.Offers()[0]; o.Outcome != Sent || o.Retry || len(g.closed) != 1 || g.closed[0] != "internet 3 sent" {
		t.Fatalf("%+v %v", o, g.closed)
	}
}

func TestCanceledIsNotRetried(t *testing.T) {
	c, g, _, _ := setup()
	c.Offer(offer("internet", 3))
	_ = c.Accept(context.Background(), "internet", "travail", 1, nil)
	c.Update([]*agentv1.FileSendState{{Source: "internet", OfferId: 3, Outcome: agentv1.FileSendState_OUTCOME_CANCELED}})
	if o := c.Offers()[0]; o.Retry || len(g.closed) != 1 {
		t.Fatalf("%+v %v", o, g.closed)
	}
	if _, _, err := c.Retry("internet", 1); err == nil {
		t.Fatal("retried")
	}
	c.Dismiss("internet")
	if len(g.closed) != 1 {
		t.Fatalf("closed twice %v", g.closed)
	}
}

func TestTooLargeAndSelf(t *testing.T) {
	c, _, a, _ := setup()
	big := offer("internet", 1)
	big.TooLarge = true
	c.Offer(big)
	if err := c.Accept(context.Background(), "internet", "travail", 1, nil); err == nil {
		t.Fatal("too large accepted")
	}
	c.Offer(offer("perso", 2))
	if err := c.Accept(context.Background(), "perso", "perso", 2, nil); err == nil {
		t.Fatal("sent to itself")
	}
	if len(a.sends) != 0 {
		t.Fatal(a.sends)
	}
}

func TestCancel(t *testing.T) {
	c, _, a, _ := setup()
	c.Offer(offer("internet", 3))
	_ = c.Cancel(context.Background(), "internet")
	if len(a.canceled) != 0 {
		t.Fatal("canceled an offer not accepted")
	}
	_ = c.Accept(context.Background(), "internet", "travail", 1, nil)
	_ = c.Cancel(context.Background(), "internet")
	if len(a.canceled) != 1 {
		t.Fatal("not canceled")
	}
	// A declined offer without its guest agent is forgotten.
	c.Offer(offer("perso", 4))
	c.Disconnected("perso")
	for _, o := range c.Offers() {
		if o.Source == "perso" {
			t.Fatal("kept")
		}
	}
}

func TestReconnectCannotReuseChoice(t *testing.T) {
	c, g, a, changes := setup()
	c.Offer(offer("internet", 1))
	first := c.Offers()[0]
	if *changes != 1 || len(a.sends) != 0 || len(g.opened) != 0 {
		t.Fatal("offer should only notify the bar")
	}
	c.Disconnected("internet")
	replacement := offer("internet", 1)
	replacement.Name = "autre.pdf"
	c.Offer(replacement)
	c.DeclineUnchosen("internet", first.Revision)
	c.Decline("internet", first.Revision)
	if err := c.Accept(t.Context(), "internet", "travail", first.Revision, nil); err != errGone || len(a.sends) != 0 {
		t.Fatalf("stale click: %v, %v", err, a.sends)
	}
	current := c.Offers()
	if len(current) != 1 || current[0].Name != replacement.Name || current[0].Revision == first.Revision {
		t.Fatalf("replacement lost: %v", current)
	}
	if err := c.Accept(t.Context(), "internet", "travail", current[0].Revision, nil); err != nil || len(a.sends) != 1 {
		t.Fatalf("fresh choice: %v", err)
	}
}

// While osixia-atoll-agent answers, the send counts as running: the offer the
// gateway sends again changes nothing, and the send stays followed.
func TestOfferAgainWhileTheAgentAnswers(t *testing.T) {
	c, g, a, _ := setup()
	c.Offer(offer("internet", 1))
	revision := c.Offers()[0].Revision
	a.during = func() {
		c.Offer(offer("internet", 1))
		if busy := c.Busy(); len(busy) != 2 {
			t.Errorf("islets free during the call: %v", busy)
		}
	}
	if err := c.Accept(t.Context(), "internet", "travail", revision, nil); err != nil {
		t.Fatal(err)
	}
	if o := c.Offers(); len(o) != 1 || o[0].Revision != revision || o[0].Destination != "travail" || len(g.opened) != 2 {
		t.Fatalf("send forgotten: %+v, opened %v", o, g.opened)
	}
}

// An islet whose guest agent goes away while osixia-atoll-agent answers no
// longer holds the files: nothing stays offered nor runs unseen, whatever the
// answer, and an offer made after it came back, even under the same
// identifier, waits for its own choice.
func TestDisconnectedWhileTheAgentAnswers(t *testing.T) {
	refused := errors.New("fermé")
	for name, test := range map[string]struct {
		answer, want error
		back, lost   bool
	}{
		"accepted":           {want: errGone},
		"refused":            {answer: refused, want: refused},
		"accepted, back":     {want: errGone, back: true},
		"refused, back":      {answer: refused, want: refused, back: true},
		"accepted, lost too": {want: errGone, back: true, lost: true},
	} {
		t.Run(name, func(t *testing.T) {
			c, g, a, _ := setup()
			ended := 0
			c.Ended = func(_, _ string, sent bool) {
				if sent {
					t.Error("reported as received")
				}
				ended++
			}
			c.Offer(offer("internet", 1))
			revision := c.Offers()[0].Revision
			a.err = test.answer
			a.during = func() {
				c.Disconnected("internet")
				if busy := c.Busy(); len(busy) != 2 {
					t.Errorf("islets free during the call: %v", busy)
				}
				if test.back {
					other := offer("internet", 1)
					other.Name = "autre.pdf"
					c.Offer(other)
				}
				if test.lost {
					c.Disconnected("internet")
				}
			}
			if err := c.Accept(t.Context(), "internet", "travail", revision, nil); err != test.want {
				t.Fatalf("answer %v, want %v", err, test.want)
			}
			if len(a.canceled) != 1 || len(g.opened) != 0 || ended != 1 || len(c.Busy()) != 0 {
				t.Fatalf("canceled %v, opened %v, ended %d, busy %v", a.canceled, g.opened, ended, c.Busy())
			}
			o := c.Offers()
			if !test.back || test.lost {
				if len(o) != 0 {
					t.Fatalf("still offered: %+v", o)
				}
				return
			}
			if len(o) != 1 || o[0].Name != "autre.pdf" || o[0].Revision == revision || o[0].Destination != "" || o[0].Problem != "" {
				t.Fatalf("new offer %+v", o)
			}
		})
	}
}

// An islet whose guest agent goes away during its send no longer holds the
// files: the send ends without another try nor an offer to close, and what it
// offered since it came back, even under the same identifier, shows once the
// result was closed.
func TestDisconnectedWhileSending(t *testing.T) {
	for name, back := range map[string]bool{"gone": false, "back": true} {
		t.Run(name, func(t *testing.T) {
			c, g, a, _ := setup()
			c.Offer(offer("internet", 1))
			if err := c.Accept(t.Context(), "internet", "travail", 1, nil); err != nil {
				t.Fatal(err)
			}
			c.Disconnected("internet")
			if back {
				other := offer("internet", 1)
				other.Name = "autre.pdf"
				c.Offer(other)
			}
			if o := c.Offers(); len(o) != 1 || o[0].Name != "facture.pdf" || len(c.Busy()) != 2 {
				t.Fatalf("running send forgotten: %+v", o)
			}
			c.Update([]*agentv1.FileSendState{{Source: "internet", Destination: "travail", OfferId: 1, Outcome: agentv1.FileSendState_OUTCOME_SOURCE_FAILED}})
			if o := c.Offers(); len(o) != 1 || o[0].Outcome != SourceFailed || o[0].Retry {
				t.Fatalf("result: %+v", o)
			}
			c.Dismiss("internet")
			// Under the same identifier, closing the former offer would close
			// the new one.
			if len(g.closed) != 0 {
				t.Fatalf("closed %v", g.closed)
			}
			o := c.Offers()
			if !back {
				if len(o) != 0 {
					t.Fatalf("still offered: %+v", o)
				}
				return
			}
			if len(o) != 1 || o[0].Name != "autre.pdf" || o[0].Destination != "" || o[0].Outcome != "" {
				t.Fatalf("new offer ignored: %+v", o)
			}
			if err := c.Accept(t.Context(), "internet", "travail", o[0].Revision, nil); err != nil || len(a.sends) != 2 {
				t.Fatalf("new offer: %v", err)
			}
		})
	}
}

// The failure may be known just before its islet goes away: it stays to be
// read, and what the islet offers afterwards replaces it.
func TestDisconnectedAfterTheSend(t *testing.T) {
	c, g, _, _ := setup()
	c.Offer(offer("internet", 1))
	if err := c.Accept(t.Context(), "internet", "travail", 1, nil); err != nil {
		t.Fatal(err)
	}
	c.Update([]*agentv1.FileSendState{{Source: "internet", Destination: "travail", OfferId: 1, Outcome: agentv1.FileSendState_OUTCOME_SOURCE_FAILED}})
	if o := c.Offers(); len(o) != 1 || !o[0].Retry {
		t.Fatalf("no other try: %+v", o)
	}
	c.Disconnected("internet")
	if o := c.Offers(); len(o) != 1 || o[0].Outcome != SourceFailed || o[0].Retry {
		t.Fatalf("result: %+v", o)
	}
	if _, _, err := c.Retry("internet", 1); err != errGone {
		t.Fatalf("tried again without its files: %v", err)
	}
	other := offer("internet", 1)
	other.Name = "autre.pdf"
	c.Offer(other)
	if o := c.Offers(); len(o) != 1 || o[0].Name != "autre.pdf" || o[0].Outcome != "" || len(g.closed) != 0 {
		t.Fatalf("new offer: %+v, closed %v", o, g.closed)
	}
}

// The destination opens before osixia-atoll-agent is asked: the offer says so, both
// islets stay busy meanwhile, and declining then ends the wait without a
// send.
func TestAcceptWaitsForTheDestination(t *testing.T) {
	c, g, a, _ := setup()
	c.Changed = func() {} // called from two goroutines here
	c.Offer(offer("internet", 2))
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- c.Accept(context.Background(), "internet", "travail", 1, func(ctx context.Context) error {
			close(started)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	<-started
	if o := c.Offers(); len(o) != 1 || o[0].Opening != "travail" || o[0].Destination != "" {
		t.Fatalf("while opening: %+v", o)
	}
	if busy := c.Busy(); len(busy) != 2 || busy[0] != "internet" || busy[1] != "travail" {
		t.Fatalf("busy %v", busy)
	}
	c.Waiting("internet")
	if o := c.Offers(); !o[0].Waiting {
		t.Fatalf("not waiting: %+v", o)
	}
	c.Decline("internet", 1)
	if err := <-done; err != nil {
		t.Fatalf("declined while opening: %v", err)
	}
	if len(a.sends) != 0 || len(g.opened) != 0 || len(c.Busy()) != 0 || len(g.closed) != 1 {
		t.Fatalf("sends %v opened %v busy %v closed %v", a.sends, g.opened, c.Busy(), g.closed)
	}

	// Ready, the send goes to osixia-atoll-agent; not ready, the offer waits again.
	c.Offer(offer("internet", 3))
	if err := c.Accept(context.Background(), "internet", "travail", 2, func(context.Context) error { return errors.New("pas prêt") }); err == nil {
		t.Fatal("accepted a destination not ready")
	}
	if o := c.Offers(); len(o) != 1 || o[0].Opening != "" || len(c.Busy()) != 0 || len(a.sends) != 0 {
		t.Fatalf("after a failed opening: %+v busy %v", o, c.Busy())
	}
	close(release)
	if err := c.Accept(context.Background(), "internet", "travail", 2, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(a.sends) != 1 || c.Offers()[0].Destination != "travail" {
		t.Fatalf("sends %v offers %+v", a.sends, c.Offers())
	}
}

// The interface checks again what the gateway passes (ARCHITECTURE.md 7.1).
func TestOfferOutOfTheContractIsRefused(t *testing.T) {
	for name, o := range map[string]*gatewayv1.SendOffer{
		"no identifier": offer("internet", 0),
		"path":          {InstanceId: "internet", OfferId: 1, Name: "../a", ItemCount: 1, FileCount: 1},
		"bidi":          {InstanceId: "internet", OfferId: 1, Name: "a\u202eb", ItemCount: 1, FileCount: 1},
	} {
		c, g, _, _ := setup()
		c.Offer(o)
		if len(c.Offers()) != 0 || len(g.closed) != 1 {
			t.Errorf("%s: offers %v closed %v", name, c.Offers(), g.closed)
		}
	}
	c, _, a, _ := setup()
	nothing := offer("internet", 1)
	nothing.ItemCount = 0
	c.Offer(nothing)
	if got := c.Offers(); len(got) != 1 || !got[0].TooLarge {
		t.Fatalf("totals out of the contract not too large: %v", got)
	}
	if err := c.Accept(context.Background(), "internet", "travail", 1, nil); err == nil || len(a.sends) != 0 {
		t.Fatal("sent", err, a.sends)
	}
}
