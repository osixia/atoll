package desktop

import (
	"context"
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
)

type resourcesProbe struct {
	environments.Simulated
	reads int
}

func (p *resourcesProbe) Resources(ctx context.Context, id string) (environments.Resources, error) {
	p.reads++
	return p.Simulated.Resources(ctx, id)
}

func TestHiddenInterfaceDoesNotCollectResources(t *testing.T) {
	engine := &resourcesProbe{}
	app := &App{ctx: context.Background(), Environments: &environments.Manager{Engine: engine}}
	api := NewAPI(app)
	for _, view := range []View{ViewFull, ViewMini} {
		app.view = view
		if _, err := api.EnvironmentResources("debian"); err != nil {
			t.Fatal(err)
		}
	}
	app.visible, app.view = true, ViewMini
	if _, err := api.EnvironmentResources("debian"); err != nil {
		t.Fatal(err)
	}
	if engine.reads != 0 {
		t.Fatal("a hidden page or compact view collected resources")
	}
	app.view = ViewFull
	if got, err := api.EnvironmentResources("debian"); err != nil || !got.Simulated || engine.reads != 1 {
		t.Fatalf("visible page did not collect resources: %+v, %v", got, err)
	}
}
