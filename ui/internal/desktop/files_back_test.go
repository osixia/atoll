package desktop

import (
	"context"
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/filesend"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

// « Revenir à » is offered while the destination covers the source on the
// screen of the view, and forgotten once the source shows there again or
// its send is gone.
func TestFilesBackFollowsTheScreen(t *testing.T) {
	ctx := context.Background()
	m := &environments.Manager{Engine: &environments.Simulated{}}
	a := &App{Environments: m, Files: &filesend.Coordinator{Gateway: &presentationGateway{}, Agent: presentationAgent{}, Shown: func(string) bool { return true }, Name: func(id string) string { return id }}}
	a.Files.Offer(&gatewayv1.SendOffer{InstanceId: "debian", OfferId: 1, Name: "facture.pdf", ItemCount: 1, FileCount: 1, TotalSize: 10})
	show := func(id string, outputs ...string) {
		t.Helper()
		if err := m.SetLayout(ctx, environments.Layout{id: outputs}); err != nil {
			t.Fatal(err)
		}
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	show("debian", "eDP-1")
	a.filesBack = map[string]filesReturn{"debian": {output: "eDP-1", screens: []string{"eDP-1"}}}
	// Still shown there: nothing to go back to.
	if got := a.filesBackList(); len(got) != 0 {
		t.Fatalf("source still shown, got %v", got)
	}
	a.filesBack = map[string]filesReturn{"debian": {output: "eDP-1", screens: []string{"eDP-1"}}}
	show("ubuntu", "eDP-1")
	if got := a.filesBackList(); !slices.Equal(got, []string{"debian"}) {
		t.Fatalf("covered source, got %v", got)
	}
	a.Files.Decline("debian", 1)
	if got := a.filesBackList(); len(got) != 0 || len(a.filesBack) != 0 {
		t.Fatalf("send gone, got %v, kept %v", got, a.filesBack)
	}
}
