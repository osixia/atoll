package desktop

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
)

// withdrawingAgent gives a policy and what it withdraws.
type withdrawingAgent struct {
	policyAgent
	// mu: the interface also reads it in the background, after a change of
	// the documents.
	mu          sync.Mutex
	withdrawals []*agentv1.IsletWithdrawal
	byPolicy    []string
	confirmed   []bool
	seen        []string
	// instances are the names it keeps for the islets.
	instances map[string]string
}

func (w *withdrawingAgent) Call(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch r.Action {
	case agentv1.Action_ACTION_SET_POLICY:
		w.confirmed = append(w.confirmed, r.ConfirmIsletWithdrawal)
	case agentv1.Action_ACTION_ISLET_WITHDRAWAL_SEEN:
		w.seen = append(w.seen, r.Environment)
		w.withdrawals = nil
	}
	response, err := w.policyAgent.Call(ctx, r)
	response.IsletWithdrawals, response.IsletsByPolicy = w.withdrawals, w.byPolicy
	response.IsletInstances = w.instances
	return response, err
}

const goneIslet, otherIslet = "islet-aaaaaaaa", "islet-bbbbbbbb"

func withdrawnDesktop(t *testing.T, agent *withdrawingAgent) (*App, *API) {
	t.Helper()
	a, api := trialIslets(t,
		islets.Record{ID: goneIslet, Name: "Bureau", Instance: "bureau", Verified: true, Publisher: "osixia", PublisherIslet: "debian"},
		islets.Record{ID: otherIslet, Name: "Perso", Instance: "perso"})
	a.Agent = &agentclient.Client{IPC: agent}
	a.readDocumentsAgain(t.Context())
	environments.SetImported(a.Islets.List())
	t.Cleanup(func() { environments.SetImported(nil) })
	return a, api
}

// What the agent erased leaves the interface too, its name kept to say it
// until the person has seen it; what still closes stays.
func TestForgetWithdrawnIslet(t *testing.T) {
	agent := &withdrawingAgent{policyAgent: policyAgent{policy: []byte(`{}`)}, withdrawals: []*agentv1.IsletWithdrawal{{Environment: goneIslet, Organization: true}}}
	a, api := withdrawnDesktop(t, agent)
	a.forgetWithdrawn()
	if got := a.withdrawnIslets(); len(a.Islets.List()) != 2 || len(got) != 1 || got[0].Removed {
		t.Fatalf("under way: %+v", got)
	}
	if api.SeeWithdrawnIslet(goneIslet) == nil || len(agent.seen) != 0 {
		t.Fatal("seen before it is gone")
	}
	// Another message: one already given is still being read.
	agent.mu.Lock()
	agent.withdrawals = []*agentv1.IsletWithdrawal{{Environment: goneIslet, Organization: true, Removed: true}}
	agent.mu.Unlock()
	a.readDocumentsAgain(t.Context())
	a.forgetWithdrawn()
	if list := a.Islets.List(); len(list) != 1 || list[0].ID != otherIslet {
		t.Fatalf("left %+v", list)
	}
	if _, err := os.Stat(filepath.Join(a.Islets.Dir, goneIslet)); !os.IsNotExist(err) {
		t.Fatalf("its folder: %v", err)
	}
	if got := a.withdrawnIslets(); len(got) != 1 || got[0].Name != "Bureau" || !got[0].Organization || !got[0].Removed {
		t.Fatalf("told %+v", got)
	}
	if err := api.SeeWithdrawnIslet(goneIslet); err != nil || !slices.Equal(agent.seen, []string{goneIslet}) || len(a.withdrawnIslets()) != 0 {
		t.Fatalf("seen: %v, %v", err, agent.seen)
	}
}

// An archipelago opened again erases only the islets the policy brought,
// when the person has only those imposed, and only once confirmed.
func TestErasedByOpening(t *testing.T) {
	const fixed = `{"archipelagos":{"travail":{"name":"Travail","cohabitation":"standby","islets":[{"key":"bureau","image":"osixia/debian"},{"key":"perso"}]}},"islets":{"bureau":{"image":"osixia/debian","installed":{"value":true,"imposed":true}}}`
	closed := fixed + `,"isletChanges":{"value":false,"imposed":true}}`
	for name, test := range map[string]struct {
		policy   string
		byPolicy []string
		erased   []string
	}{
		"only those imposed":         {closed, []string{goneIslet}, []string{goneIslet}},
		"added by the administrator": {closed, nil, nil},
		"others may be added":        {fixed + `}`, []string{goneIslet}, nil},
	} {
		agent := &withdrawingAgent{policyAgent: policyAgent{policy: []byte(test.policy)}, byPolicy: test.byPolicy}
		a, api := withdrawnDesktop(t, agent)
		groups, _ := a.groupPolicies()
		if !slices.Equal(groups["travail"].Erased, test.erased) {
			t.Errorf("%s: %v", name, groups["travail"].Erased)
		}
		if err := api.FixArchipelago("travail", false, len(test.erased) != 0); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if p, err := policy.Parse(agent.policy); err != nil || len(p.Archipelagos) != 0 || len(p.Islets) != 0 || !slices.Equal(agent.confirmed, []bool{len(test.erased) != 0}) {
			t.Errorf("%s: %s, confirmed %v, %v", name, agent.policy, agent.confirmed, err)
		}
		// What is about to leave takes no new place.
		if gone, other := a.environmentGroup(goneIslet), a.environmentGroup(otherIslet); (gone == other) != (len(test.erased) == 0) {
			t.Errorf("%s: in %q, the other in %q", name, gone, other)
		}
	}
}

// What the policy or the file of an islet forbids is said for each right,
// islet by islet: the policy lifts what the file forbids for this islet only.
func TestResetAndRemovalRefused(t *testing.T) {
	for _, c := range []struct {
		policy         string
		reset, removal []string
	}{
		{`{"islets":{"bureau":{"image":"osixia/debian","resets":{"value":false,"imposed":true},"removals":{"value":true,"imposed":true}}}}`, []string{goneIslet}, []string{}},
		{`{"isletRemovals":{"value":true,"imposed":true}}`, []string{}, []string{goneIslet}},
		{`{"isletRemovals":{"value":false,"imposed":true}}`, []string{}, []string{goneIslet, otherIslet}},
	} {
		a, _ := trialIslets(t,
			islets.Record{ID: goneIslet, Name: "Bureau", Instance: "bureau", Verified: true, Publisher: "osixia", PublisherIslet: "debian", Limits: isletfile.Limits{NoRemoval: true}},
			islets.Record{ID: otherIslet, Name: "Perso", Instance: "perso"})
		a.Agent = &agentclient.Client{IPC: &withdrawingAgent{policyAgent: policyAgent{policy: []byte(c.policy)}}}
		a.readDocumentsAgain(t.Context())
		reset, removal := a.resetRefused(), a.removalRefused()
		slices.Sort(removal)
		slices.Sort(c.removal)
		if !slices.Equal(reset, c.reset) || !slices.Equal(removal, c.removal) {
			t.Fatalf("%s: reset %v, removal %v", c.policy, reset, removal)
		}
	}
}

// The switch of an islet whose file forbids a right: off until the
// administrator turns it on, which writes the yes that lifts it; the yes of
// the others is still the absence of a rule.
func TestLiftIsletLimits(t *testing.T) {
	// The second made by the person: osixia-atoll-agent alone keeps its name.
	agent := &withdrawingAgent{policyAgent: policyAgent{policy: []byte(`{}`)}, instances: map[string]string{goneIslet: "bureau", otherIslet: "0123456789abcdef"}}
	a, api := trialIslets(t,
		islets.Record{ID: goneIslet, Name: "Bureau", Instance: "bureau", Verified: true, Publisher: "osixia", PublisherIslet: "debian", Limits: isletfile.Limits{NoRemoval: true}},
		islets.Record{ID: otherIslet, Name: "Perso", Limits: isletfile.Limits{NoReset: true}})
	a.Agent = &agentclient.Client{IPC: agent}
	a.readDocumentsAgain(t.Context())
	environments.SetImported(a.Islets.List())
	t.Cleanup(func() { environments.SetImported(nil) })
	set := func(id, rule string, allowed bool) {
		t.Helper()
		if err := api.SetIsletRule(id, rule, allowed); err != nil {
			t.Fatal(err)
		}
	}
	if got := a.isletPolicies(); !slices.Equal(got[goneIslet].ByFile, []string{"removals"}) || !slices.Equal(got[otherIslet].ByFile, []string{"resets"}) {
		t.Fatalf("by file: %+v", got)
	}
	set(goneIslet, "removals", true)
	set(goneIslet, "resets", true)
	// Unsigned, named by its instance alone.
	set(otherIslet, "resets", true)
	if i := a.policy().Islets["bureau"]; i.Removals == nil || !i.Removals.Imposed || !bool(i.Removals.Value) || i.Resets != nil {
		t.Fatalf("lifted: %s", agent.policy)
	}
	if got := a.isletPolicies(); len(got[goneIslet].ByFile) != 0 || len(got[otherIslet].ByFile) != 0 || len(a.removalRefused()) != 0 || len(a.resetRefused()) != 0 {
		t.Fatalf("still refused: %+v, %s", got, agent.policy)
	}
	set(goneIslet, "removals", false)
	if got := a.isletPolicies()[goneIslet]; !slices.Contains(got.Forbidden, "removals") || !slices.Equal(a.removalRefused(), []string{goneIslet}) {
		t.Fatalf("refused again: %+v", got)
	}
}
