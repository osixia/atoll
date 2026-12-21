package desktop

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/filesend"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

type presentationGateway struct{ closed bool }

func (g *presentationGateway) CloseOffer(_ string, _ uint32, sent bool) { g.closed = sent }
func (*presentationGateway) OpenFiles(string)                           {}

type presentationAgent struct{}

func (presentationAgent) SendFiles(context.Context, *agentv1.FileSend) error { return nil }
func (presentationAgent) CancelSend(context.Context, string, uint32) error   { return nil }

func TestFilePresentationDoesNotDelayReceiptOrKeepIsletsBusy(t *testing.T) {
	for _, outcome := range []agentv1.FileSendState_Outcome{agentv1.FileSendState_OUTCOME_SENT, agentv1.FileSendState_OUTCOME_DESTINATION_FAILED} {
		t.Run(outcome.String(), func(t *testing.T) {
			g := &presentationGateway{}
			a := &App{Files: &filesend.Coordinator{Gateway: g, Agent: presentationAgent{}, Shown: func(string) bool { return true }, Name: func(id string) string { return id }}}
			a.Files.Changed = a.followFilePresentation
			a.Files.Offer(&gatewayv1.SendOffer{InstanceId: "debian", OfferId: 1, Name: "facture.pdf", ItemCount: 1, FileCount: 1, TotalSize: 10})
			if err := a.Files.Accept(context.Background(), "debian", "internet", 1, nil); err != nil {
				t.Fatal(err)
			}
			a.Files.Update([]*agentv1.FileSendState{{Source: "debian", Destination: "internet", OfferId: 1, Outcome: outcome}})
			success := outcome == agentv1.FileSendState_OUTCOME_SENT
			if len(a.Files.Busy()) != 0 {
				t.Fatal("visual delay retains busy islets")
			}
			if g.closed != success {
				t.Fatal("receipt not immediately reported")
			}
			if a.fileOffers()[0].ArrivalPending != success {
				t.Fatal("only success should wait visually")
			}
			if a.Files.Offers()[0].ArrivalPending {
				t.Fatal("presentation mutated coordinator")
			}
			if success {
				p := a.filePresentations["debian"]
				p.until = time.Now().Add(-time.Second)
				if a.fileOffers()[0].ArrivalPending || a.deferFileArrival("debian", "internet") {
					t.Fatal("long transfer incurs additional delay")
				}
			}
			a.Files.Dismiss("debian")
			if len(a.filePresentations) != 0 {
				t.Fatal("closed result retains presentation")
			}
		})
	}
}

// A click elsewhere only hides the view of a result: its icon stays to see
// it again; its « Fermer » forgets it.
func TestResultStaysUntilClosed(t *testing.T) {
	g := &presentationGateway{}
	a := &App{Files: &filesend.Coordinator{Gateway: g, Agent: presentationAgent{}, Shown: func(string) bool { return true }, Name: func(id string) string { return id }}}
	a.Files.Offer(&gatewayv1.SendOffer{InstanceId: "debian", OfferId: 1, Name: "facture.pdf", ItemCount: 1, FileCount: 1, TotalSize: 10})
	if err := a.Files.Accept(context.Background(), "debian", "internet", 1, nil); err != nil {
		t.Fatal(err)
	}
	a.Files.Update([]*agentv1.FileSendState{{Source: "debian", Destination: "internet", OfferId: 1, Outcome: agentv1.FileSendState_OUTCOME_SENT}})
	if got := fileOffersIndicator(a.Files.Offers(), "debian"); len(got) != 1 || got[0].State != "ended" {
		t.Fatalf("result forgotten by a click elsewhere: %v", got)
	}
	(&API{app: a}).DismissFiles("debian")
	if len(a.Files.Offers()) != 0 {
		t.Fatal("« Fermer » kept the result")
	}
}
