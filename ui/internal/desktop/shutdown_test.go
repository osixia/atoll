package desktop

import (
	"context"
	"errors"
	"fmt"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/preferences"
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/station"
)

// stopProbe is a guest that does not follow a close (stuck), or that waits
// for release before closing.
type stopProbe struct {
	environments.Simulated
	stuck   string
	release chan struct{}
}

func (p *stopProbe) Stop(ctx context.Context, id string) error {
	if id == p.stuck {
		return fmt.Errorf("%s ne s’est pas fermé : %w.", id, environments.ErrNotClosed)
	}
	if p.release != nil {
		<-p.release
	}
	return p.Simulated.Stop(ctx, id)
}

// stationProbe counts the shutdowns of the computer.
type stationProbe struct {
	station.Host
	shutdowns   int
	shutdownErr error
}

func (s *stationProbe) Shutdown(restart bool) error {
	s.shutdowns++
	return s.shutdownErr
}

func shutdownApp(t *testing.T, engine environments.Engine, open ...string) (*App, *stationProbe) {
	t.Helper()
	computer := &stationProbe{}
	app := &App{ctx: context.Background(), Environments: &environments.Manager{Engine: engine}, Station: computer}
	for _, id := range open {
		if err := app.Environments.Prepare(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	return app, computer
}

func state(app *App, id string) environments.Status {
	for _, s := range app.Environments.Statuses() {
		if s.ID == id {
			return s
		}
	}
	return environments.Status{}
}

func TestLogoutClosesEnvironmentsWithoutTurningOff(t *testing.T) {
	app, computer := shutdownApp(t, &stopProbe{}, "debian")
	ended := false
	app.exit = func() { ended = true }
	if err := NewAPI(app).Logout(false); err != nil {
		t.Fatal(err)
	}
	if state(app, "debian").State != environments.StateOff {
		t.Fatal("environment still open at the logout")
	}
	if computer.shutdowns != 0 {
		t.Fatalf("%d shutdowns", computer.shutdowns)
	}
	if !ended {
		t.Fatal("the interface goes on")
	}
}

func TestShutdownClosesEnvironmentsFirst(t *testing.T) {
	app, computer := shutdownApp(t, &stopProbe{}, "debian", "ubuntu")
	if err := NewAPI(app).Shutdown(false, false); err != nil {
		t.Fatal(err)
	}
	if state(app, "debian").State != environments.StateOff || state(app, "ubuntu").State != environments.StateOff {
		t.Fatal("environments still open at the shutdown")
	}
	if computer.shutdowns != 1 {
		t.Fatalf("%d shutdowns", computer.shutdowns)
	}
}

func TestShutdownHeldBackUntilForced(t *testing.T) {
	app, computer := shutdownApp(t, &stopProbe{stuck: "ubuntu"}, "debian", "ubuntu")
	api := NewAPI(app)
	// The state says it, not the error: the screen asks to force by it.
	err := api.Shutdown(false, false)
	if err != nil || computer.shutdowns != 0 {
		t.Fatalf("shutdown with an environment that did not close: %v, %d shutdowns", err, computer.shutdowns)
	}
	if !state(app, "ubuntu").Stuck || state(app, "debian").State != environments.StateOff {
		t.Fatal("the environment that did not close is not said")
	}
	if l := app.leavingNow(); l == nil || !l.Stuck || l.How != "off" {
		t.Fatalf("the screen of the shutdown does not ask to force: %+v", l)
	}
	if err := api.Shutdown(false, true); err != nil {
		t.Fatal(err)
	}
	if state(app, "ubuntu").State != environments.StateOff || computer.shutdowns != 1 {
		t.Fatal("forcing did not stop the environment and the computer")
	}
}

func TestCancelledShutdownKeepsComputerOn(t *testing.T) {
	engine := &stopProbe{release: make(chan struct{})}
	app, computer := shutdownApp(t, engine, "debian")
	api := NewAPI(app)
	done := make(chan error)
	go func() { done <- api.Shutdown(false, false) }()
	for state(app, "debian").Operation != environments.OperationClosing {
	}
	api.CancelShutdown()
	close(engine.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if l := app.leavingNow(); l != nil {
		t.Fatalf("the screen of the shutdown stays after a cancel: %+v", l)
	}
	// The close stops waiting: the islet is no longer said closing.
	if computer.shutdowns != 0 || state(app, "debian").Operation != "" {
		t.Fatal("a cancelled shutdown turned the computer off, or still waits")
	}
}

func TestStuckOnlyKeepsOtherErrors(t *testing.T) {
	notClosed := fmt.Errorf("Ubuntu ne s’est pas fermé : %w.", environments.ErrNotClosed)
	other := errors.New("L’affichage ne fonctionne pas.")
	if stuckOnly(notClosed) != nil || stuckOnly(errors.Join(notClosed, notClosed)) != nil {
		t.Fatal("environments that did not close are given as an error")
	}
	if err := errors.Join(notClosed, other); stuckOnly(err) != err || stuckOnly(other) != other {
		t.Fatal("another failure is lost")
	}
}

type trialIPC struct{ requests []agentv1.Action }

func (w *trialIPC) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	w.requests = append(w.requests, r.Action)
	return &agentv1.Response{Instance: 1, Revision: 1, Installation: agentv1.Installation_INSTALLATION_ISO}, nil
}

// A prepared system update takes effect at the next start whatever the
// shutdown: turning off asks the agent nothing about it, and a refused
// shutdown stays visible (ARCHITECTURE.md 13.3, « Prise d’effet »).
func TestShutdownWithPreparedUpdateChoosesNothing(t *testing.T) {
	app, computer := shutdownApp(t, &stopProbe{stuck: "debian"}, "debian")
	w := &trialIPC{}
	app.Agent = &agentclient.Client{IPC: w}
	app.Preferences = preferences.Load("")
	if err := app.Agent.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	app.isletUpdates.shown.Plan.SystemPrepared = "2"
	w.requests = nil
	api := NewAPI(app)
	if err := api.Shutdown(true, false); err != nil {
		t.Fatal(err)
	}
	if l := app.leavingNow(); l == nil || !l.Stuck || computer.shutdowns != 0 {
		t.Fatalf("shutdown went on before the islets closed: %v", l)
	}
	computer.shutdownErr = errors.New("refused")
	if err := api.Shutdown(true, true); !errors.Is(err, computer.shutdownErr) {
		t.Fatal(err)
	}
	if l := app.leavingNow(); l == nil || l.Failure == "" || l.Stuck || l.How != "restart" {
		t.Fatalf("failure not visible: %+v", l)
	}
	api.CancelShutdown()
	if app.leavingNow() != nil || computer.shutdowns != 1 {
		t.Fatal("acknowledging the failure retried shutdown")
	}
	if len(w.requests) != 0 {
		t.Fatalf("the shutdown asked the agent: %v", w.requests)
	}
}

// An islet that does not close is forced whatever waits for its close, here a
// backup (ARCHITECTURE.md 11.1.2); any other operation still holds it.
func TestStuckForcedDuringAnotherOperation(t *testing.T) {
	app, _ := shutdownApp(t, &stopProbe{stuck: "debian"}, "debian")
	if err := app.controlEnvironment("debian", string(environments.ReleaseStop)); err == nil {
		t.Fatal("a close not followed reports no error")
	}
	end, err := app.Environments.Begin("debian", environments.OperationSaving, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	if err := app.forceCloseEnvironment("debian"); err != nil {
		t.Fatal(err)
	}
	if s := state(app, "debian"); s.State != environments.StateOff || s.Stuck {
		t.Fatalf("after a forced close: %+v, want off", s)
	}
	if app.forceCloseEnvironment("debian") == nil {
		t.Fatal("an islet under a backup, not stuck, was forced")
	}
}
