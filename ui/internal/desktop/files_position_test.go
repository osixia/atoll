package desktop

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/filesend"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

func TestFileResultStaysAtSource(t *testing.T) {
	for _, tc := range []struct {
		name                                                string
		sent, sourceShown, destinationShown, shared, unplug bool
		want                                                string
	}{
		{"success stays at sender", true, true, true, false, false, "left"},
		{"failure at sender", false, true, true, false, false, "left"},
		{"failure with hidden sender", false, false, true, false, false, "left"},
		{"success with hidden receiver", true, true, false, false, false, "left"},
		{"shared screen failure", false, false, true, true, false, "left"},
		{"shared screen success", true, false, true, true, false, "left"},
		{"unplugged sender screen", false, false, true, false, true, "right"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receiver := "right"
			if tc.shared {
				receiver = "left"
			}
			ctx := context.Background()
			m := &environments.Manager{Engine: &environments.Simulated{}, Group: func(string) string { return "" }}
			if err := m.SetLayout(ctx, environments.Layout{"debian": {"left"}, "internet": {receiver}}); err != nil {
				t.Fatal(err)
			}
			for _, s := range []struct {
				id    string
				shown bool
			}{{"debian", tc.sourceShown}, {"internet", tc.destinationShown}} {
				if !s.shown {
					continue
				}
				if err := m.Prepare(ctx, s.id); err != nil {
					t.Fatal(err)
				}
				if err := m.Show(ctx, s.id); err != nil {
					t.Fatal(err)
				}
			}
			screens := []bar.Screen{{Name: "left", Primary: true}, {Name: "right"}}
			if tc.unplug {
				screens = []bar.Screen{{Name: "right", Primary: true}}
			}
			a := &App{Environments: m, screens: screens, output: "right"}
			a.Files = &filesend.Coordinator{Gateway: &presentationGateway{}, Agent: presentationAgent{}, Shown: func(string) bool { return true }, Name: func(id string) string { return id }}
			a.Files.Offer(&gatewayv1.SendOffer{InstanceId: "debian", OfferId: 1, Name: "rapport.pdf", ItemCount: 1, FileCount: 1, TotalSize: 10})
			if err := a.Files.Accept(ctx, "debian", "internet", 1, nil); err != nil {
				t.Fatal(err)
			}
			a.Files.Ended = a.endedFiles
			outcome := agentv1.FileSendState_OUTCOME_DESTINATION_FAILED
			if tc.sent {
				outcome = agentv1.FileSendState_OUTCOME_SENT
			}
			a.Files.Update([]*agentv1.FileSendState{{Source: "debian", Destination: "internet", OfferId: 1, Outcome: outcome}})
			if a.output != tc.want || a.device != DeviceFiles || a.waiting != ViewMini {
				t.Fatalf("output=%q device=%q waiting=%q", a.output, a.device, a.waiting)
			}
		})
	}
}

func TestFileDestinationScreenAfterUnplug(t *testing.T) {
	screens := []bar.Screen{{Name: "left"}}
	for _, tc := range []struct {
		outputs []string
		want    bool
	}{
		{[]string{"right"}, false},
		{nil, false},
		{[]string{"right", "left"}, true},
		{[]string{"left"}, true},
	} {
		if got := fileDestinationHasScreen(tc.outputs, screens); got != tc.want {
			t.Fatalf("outputs=%v got=%t want=%t", tc.outputs, got, tc.want)
		}
	}
}
