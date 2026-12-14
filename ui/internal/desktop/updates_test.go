package desktop

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/preferences"
)

type searchWatch struct{ response *agentv1.Response }

func (w *searchWatch) Call(context.Context, *agentv1.Request) (*agentv1.Response, error) {
	return w.response, nil
}

func TestSearchRescheduledByWatch(t *testing.T) {
	w := &searchWatch{}
	a := &App{Agent: &agentclient.Client{IPC: w}}
	a.isletUpdates.shown.Plan.Decision = "deferred"
	send := func(revision uint64, next int64) {
		t.Helper()
		w.response = &agentv1.Response{Instance: 1, Revision: revision}
		if next > 0 {
			w.response.IsletUpdatePlan = &agentv1.IsletUpdatePlan{NextSearchUnix: next}
		}
		if err := a.Agent.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(15 * time.Minute).Unix()
	send(1, later)
	delay, changed := a.nextSearchIn()
	if delay <= 0 {
		t.Fatal("retry already due")
	}
	send(2, later)
	send(3, 0)
	select {
	case <-changed:
		t.Fatal("unchanged or missing deadline woke the search")
	default:
	}
	send(4, time.Now().Unix())
	select {
	case <-changed:
	default:
		t.Fatal("watch did not wake the search")
	}
	send(2, later)
	if delay, _ := a.nextSearchIn(); delay != 0 || a.isletUpdatesShown().Plan.Decision != "deferred" {
		t.Fatalf("retry in %v, plan %+v", delay, a.isletUpdatesShown().Plan)
	}
}

// The rules of the updates: the defaults, then those of the computer.
func TestUpdateRules(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	if r := a.updateRules(); r.InstallDeferral != policy.DefaultUpdateDeferral || r.MaxAge != policy.DefaultUpdateMaxAge {
		t.Fatalf("defaults %+v", r)
	}
	a.setComputer(policy.Computer{UpdateMaxAge: &policy.Setting[int]{Value: 14, Imposed: true}, UpdateInstallDeferral: &policy.Setting[int]{Value: 3}})
	if r := a.updateRules(); r.MaxAge != 14 || r.InstallDeferral != 3 {
		t.Fatalf("given %+v", r)
	}
}
