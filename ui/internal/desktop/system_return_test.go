package desktop

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// returnIPC keeps the return asked and withdrawn, as the agent would.
type returnIPC struct {
	mu      sync.Mutex
	refuse  string
	asked   []string
	pending string
	// prepared is the version last asked to be prepared.
	prepared string
}

func (w *returnIPC) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	reply := &agentv1.Response{Instance: 1, Revision: 1, Installation: agentv1.Installation_INSTALLATION_ISO}
	switch r.Action {
	case agentv1.Action_ACTION_RETURN_SYSTEM:
		w.asked = append(w.asked, r.SystemUpdateVersion)
		if w.refuse != "" {
			reply.Error = w.refuse
			return reply, &agentipc.Error{Message: w.refuse}
		}
		w.pending = r.SystemUpdateVersion
	case agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE:
		w.prepared, reply.SystemUpdateVersion = r.SystemUpdateVersion, r.SystemUpdateVersion
	case agentv1.Action_ACTION_WITHDRAW_SYSTEM_RETURN:
		w.asked = append(w.asked, "withdraw")
		w.pending = ""
	case agentv1.Action_ACTION_ISLET_UPDATES:
		reply.IsletUpdatePlan = &agentv1.IsletUpdatePlan{Decision: agentv1.IsletUpdatePlan_DECISION_NONE, SystemReturn: w.pending}
	}
	return reply, nil
}

func (w *returnIPC) now() (string, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pending, slices.Clone(w.asked)
}

// withdrawn waits for the return given up beside the answer.
func (w *returnIPC) withdrawn(t *testing.T) {
	t.Helper()
	for range 500 {
		if _, asked := w.now(); slices.Contains(asked, "withdraw") {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("return not given up")
}

func returnApp(t *testing.T, probe *stopProbe, open ...string) (*API, *stationProbe, *returnIPC) {
	t.Helper()
	computer := &stationProbe{}
	app := New("", "", "", false, probe, settings.PortalCheck{})
	app.ctx, app.Station, app.Settings = t.Context(), computer, newRadios()
	for _, id := range open {
		if err := app.Environments.Prepare(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	w := &returnIPC{}
	app.Agent, app.Preferences = &agentclient.Client{IPC: w}, preferences.Load("")
	if err := app.Agent.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	return NewAPI(app), computer, w
}

// The agent first, then the usual restart; refused, nothing closes.
func TestReturnSystem(t *testing.T) {
	api, computer, w := returnApp(t, &stopProbe{}, "debian")
	if err := api.ReturnSystem("2026.12.1"); err != nil {
		t.Fatal(err)
	}
	if pending, asked := w.now(); pending != "2026.12.1" || len(asked) != 1 || computer.shutdowns != 1 {
		t.Fatal(pending, asked, computer.shutdowns)
	}

	api, computer, w = returnApp(t, &stopProbe{}, "debian")
	w.refuse = "Interdit."
	if err := api.ReturnSystem("2026.12.1"); err == nil || err.Error() != "Interdit." {
		t.Fatal(err)
	}
	if computer.shutdowns != 0 || api.app.leavingNow() != nil || state(api.app, "debian").State != "running" {
		t.Fatal("closed though refused")
	}
}

// An islet that does not close holds the restart back: the return stays
// while the question of forcing is asked, and goes with « Annuler ». A
// restart the computer refuses gives it up too.
func TestReturnSystemGivenUp(t *testing.T) {
	api, computer, w := returnApp(t, &stopProbe{stuck: "debian"}, "debian")
	if err := api.ReturnSystem("2026.12.1"); err != nil {
		t.Fatal(err)
	}
	if pending, _ := w.now(); pending == "" || computer.shutdowns != 0 {
		t.Fatal("given up before the answer")
	}
	api.CancelShutdown()
	w.withdrawn(t)

	api, computer, w = returnApp(t, &stopProbe{})
	computer.shutdownErr = errors.New("refused")
	if err := api.ReturnSystem("2026.12.1"); err == nil {
		t.Fatal("restart refused, not said")
	}
	w.withdrawn(t)

	// An ordinary shutdown cancelled asks nothing.
	api, _, w = returnApp(t, &stopProbe{stuck: "debian"}, "debian")
	_ = api.Shutdown(true, false)
	api.CancelShutdown()
	time.Sleep(20 * time.Millisecond)
	if _, asked := w.now(); len(asked) != 0 {
		t.Fatal(asked)
	}
}

// The version left aside is asked for again by name, the one that did not
// start before the one a return left.
func TestInstallLeftSystem(t *testing.T) {
	for _, c := range []struct {
		plan agentclient.IsletUpdatePlan
		want string
	}{
		{agentclient.IsletUpdatePlan{SystemLeft: "3"}, "3"},
		{agentclient.IsletUpdatePlan{SystemLeft: "3", SystemFailed: "4"}, "4"},
		{agentclient.IsletUpdatePlan{SystemLeft: "3", SystemFailed: "1", SystemReturnFailed: true}, "3"},
		{agentclient.IsletUpdatePlan{SystemFailed: "1", SystemReturnFailed: true}, ""},
	} {
		api, _, w := returnApp(t, &stopProbe{})
		api.app.isletUpdates.shown.Plan = c.plan
		err := api.InstallLeftSystem()
		w.mu.Lock()
		if w.prepared != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%+v: %q, %v", c.plan, w.prepared, err)
		}
		w.mu.Unlock()
	}
}

func TestReturnSystemShown(t *testing.T) {
	api, _, _ := returnApp(t, &stopProbe{})
	a := api.app
	a.isletUpdates.shown.Plan = agentclient.IsletUpdatePlan{SystemPrevious: "1", SystemLeft: "3"}
	if s := a.systemUpdateShown(); s.Previous != "1" || s.Left != "3" || !s.ReturnAllowed {
		t.Fatalf("%+v", s)
	}
	a.setComputer(policy.Computer{UpdateReturn: &policy.Setting[bool]{}})
	if a.systemUpdateShown().ReturnAllowed {
		t.Fatal("forbidden, said allowed")
	}
	source := policy.Computer{UpdateSource: &policy.Setting[policy.UpdateSource]{Value: policy.UpdateSource{URL: "https://miroir.example.org/atoll"}}}
	if a.setComputer(source); a.systemUpdateShown().Source != "" {
		t.Fatal("a source the MDM did not give")
	}
	source.Locked = map[string]policy.Lock{"updateSource": policy.LockAll}
	if a.setComputer(source); a.systemUpdateShown().Source != "miroir.example.org" {
		t.Fatal(a.systemUpdateShown().Source)
	}
	// Out of our ISO, nothing.
	added := NewAPI(&App{Agent: &agentclient.Client{IPC: &returnIPC{}}})
	if added.app.systemUpdateShown() != nil || added.ReturnSystem("1") == nil || added.CancelSystemReturn() == nil || added.InstallLeftSystem() == nil || added.SetSystemReturn(true) == nil {
		t.Fatal("return in an added session")
	}
}
