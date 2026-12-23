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

// A deadline given during a search whose end osixia-atoll-agent was not told
// does not replace the retry: the search waits isletUpdatesRetry, woken only
// by a deadline given after.
func TestSearchRetryIgnoresEarlierDeadline(t *testing.T) {
	w := &searchWatch{}
	a := &App{Agent: &agentclient.Client{IPC: w}}
	send := func(revision uint64, next int64) {
		t.Helper()
		w.response = &agentv1.Response{Instance: 1, Revision: revision, IsletUpdatePlan: &agentv1.IsletUpdatePlan{NextSearchUnix: next}}
		if err := a.Agent.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	send(1, time.Now().Add(time.Hour).Unix())
	_, during := a.nextSearchIn()
	// During the search, the watch gives a deadline already past.
	send(2, time.Now().Add(-time.Minute).Unix())
	select {
	case <-during:
	default:
		t.Fatal("watch did not close the channel of the search")
	}
	delay, changed := a.retrySearchIn()
	if delay != isletUpdatesRetry {
		t.Fatalf("retry in %v", delay)
	}
	select {
	case <-changed:
		t.Fatal("deadline given during the search woke the retry")
	default:
	}
	send(3, time.Now().Add(time.Minute).Unix())
	select {
	case <-changed:
	default:
		t.Fatal("deadline given after the retry did not wake it")
	}
}

// The rules of the updates: the defaults, then those of the computer.
func TestUpdateRules(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	if r := a.updateRules(); r.DownloadDeferral != policy.DefaultUpdateDeferral || r.MaxAge != policy.DefaultUpdateMaxAge {
		t.Fatalf("defaults %+v", r)
	}
	a.setComputer(policy.Computer{UpdateMaxAge: &policy.Setting[int]{Value: 14, Imposed: true}, UpdateDownloadDeferral: &policy.Setting[int]{Value: 3}})
	if r := a.updateRules(); r.MaxAge != 14 || r.DownloadDeferral != 3 {
		t.Fatalf("given %+v", r)
	}
}

func TestTrialBootMinutesShownOnlyOnISO(t *testing.T) {
	w := &searchWatch{response: &agentv1.Response{Instance: 1, Revision: 1, Installation: agentv1.Installation_INSTALLATION_ISO}}
	a := &App{Agent: &agentclient.Client{IPC: w}, Preferences: preferences.Load("")}
	if len(a.updateRules().BootMinutesChoices) != 0 {
		t.Fatal("boot setting without ISO")
	}
	if err := a.Agent.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := a.updateRules(); r.BootMinutes != 5 || len(r.BootMinutesChoices) != 14 {
		t.Fatal(r)
	}
	a.setComputer(policy.Computer{UpdateBootMinutes: &policy.Setting[int]{Value: 12, Imposed: true}})
	if r := a.updateRules(); r.BootMinutes != 12 {
		t.Fatal(r)
	}
}

// The delay to restart, on our ISO alone, and what the bar says of it.
func TestRestartDelay(t *testing.T) {
	install := &agentv1.SystemInstall{UntilUnix: 1_800_000_000}
	w := &searchWatch{response: &agentv1.Response{Instance: 1, Revision: 1, Installation: agentv1.Installation_INSTALLATION_ISO, SystemInstall: install}}
	a := &App{Agent: &agentclient.Client{IPC: w}, Preferences: preferences.Load("")}
	if len(a.updateRules().InstallDaysChoices) != 0 || a.updateNotice() != "" {
		t.Fatal("a delay without ISO")
	}
	for _, step := range []struct {
		soon, blocked bool
		notice        string
	}{{false, false, "ready"}, {true, false, "restart"}, {true, true, "restart-needed"}} {
		install.Soon, install.Blocked = step.soon, step.blocked
		if err := a.Agent.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
		if s := a.systemUpdateShown(); s.Until != 1_800_000_000_000 || s.Blocked != step.blocked || a.updateNotice() != step.notice {
			t.Fatalf("%+v: %+v, %q", step, s, a.updateNotice())
		}
	}
	a.setComputer(policy.Computer{UpdateInstallDays: &policy.Setting[int]{Value: 7}})
	if r := a.updateRules(); r.InstallDays != 7 || len(r.InstallDaysChoices) != len(policy.UpdateInstallDaysChoices) {
		t.Fatal(r)
	}
}

func TestSystemOfferShownOnlyOnISO(t *testing.T) {
	w := &searchWatch{response: &agentv1.Response{Instance: 1, Revision: 1, Installation: agentv1.Installation_INSTALLATION_ISO}}
	a := &App{Agent: &agentclient.Client{IPC: w}, Preferences: preferences.Load("")}
	if a.systemUpdateShown() != nil {
		t.Fatal("system outside ISO")
	}
	if err := a.Agent.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.isletUpdates.shown.Plan = agentclient.IsletUpdatePlan{SystemOffer: "2026.12.2", Decision: "ask"}
	if got := a.systemUpdateShown(); !got.PrepareAllowed || got.Ready || got.Version != "2026.12.2" || a.updateNotice() != "available" {
		t.Fatal(got)
	}
	a.setPolicy(policy.Policy{PrepareUpdateKey: &policy.Setting[bool]{Imposed: true}})
	a.isletUpdates.shown.Plan = agentclient.IsletUpdatePlan{SystemPrepared: "2026.12.2"}
	if got := a.systemUpdateShown(); got.PrepareAllowed || !got.Ready || got.Version != "2026.12.2" {
		t.Fatal(got)
	}
	if err := (&API{app: a}).PrepareSystemUpdateKey("usbvm-1-2"); err == nil {
		t.Fatal("forbidden export")
	}
}
