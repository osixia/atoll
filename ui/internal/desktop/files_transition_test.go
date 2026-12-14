package desktop

import (
	"context"
	"errors"
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
)

type filesMappingEngine struct {
	environments.Simulated
	onShow func()
	fail   bool
}

func (e *filesMappingEngine) Show(ctx context.Context, env environments.Environment, outputs []string) error {
	e.onShow()
	if e.fail {
		return errors.New("display failed")
	}
	return e.Simulated.Show(ctx, env, outputs)
}

func TestFilesProgressSurvivesDestinationMapping(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fail, close bool
		shows       int
	}{
		{"success", false, false, 1},
		{"failure", true, false, 1},
		{"explicit close remains closed", false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &visibilityWindow{}
			a := &App{Window: w, visible: true, view: ViewMini, device: DeviceFiles, output: "source"}
			engine := &filesMappingEngine{fail: tc.fail, onShow: func() {
				a.dismiss() // The new viewer taking focus is not a user dismissal.
				if !a.visible {
					t.Fatal("progress disappeared during mapping")
				}
				if tc.close {
					a.visible = false
				}
			}}
			m := &environments.Manager{Engine: engine}
			a.Environments = m
			ctx := context.Background()
			if err := m.SetLayout(ctx, environments.Layout{"ubuntu": {"receiver"}}); err != nil {
				t.Fatal(err)
			}
			if err := m.Prepare(ctx, "ubuntu"); err != nil {
				t.Fatal(err)
			}
			err := a.showFilesDestination(ctx, "ubuntu")
			if (err != nil) != tc.fail {
				t.Fatalf("unexpected result: %v", err)
			}
			if a.filesTransition != 0 || w.hides != 0 || w.shows != tc.shows || a.output != "source" {
				t.Fatalf("transition=%d hides=%d shows=%d output=%q", a.filesTransition, w.hides, w.shows, a.output)
			}
		})
	}
}
