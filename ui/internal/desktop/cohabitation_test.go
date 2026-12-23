package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

func TestStartupRequiresMutualCohabitation(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	api := NewAPI(a)
	g, err := api.CreateGroup("Internet", []string{"internet"})
	if err != nil || g != "2" {
		t.Fatalf("create group: %s, %v", g, err)
	}
	if _, err := api.CreateGroup("Invalid", []string{"unknown"}); err == nil {
		t.Fatal("unknown environment accepted")
	}
	if a.canOpenTogether([]string{"debian", "internet"}) {
		t.Fatal("exclusive groups open together")
	}
	if err := api.SetGroupRelease("1", "none"); err != nil {
		t.Fatal(err)
	}
	if a.canOpenTogether([]string{"internet", "debian"}) {
		t.Fatal("source's standby choice ignored")
	}
	if err := api.SetGroupRelease("2", "stop"); err != nil {
		t.Fatal(err)
	}
	if a.canOpenTogether([]string{"internet", "debian"}) || a.canOpenTogether([]string{"debian", "internet"}) {
		t.Fatal("Internet with stop open alongside Debian")
	}
	if err := api.SetGroupRelease("2", "none"); err != nil {
		t.Fatal(err)
	}
	if !a.canOpenTogether([]string{"internet", "debian"}) {
		t.Fatal("cohabiting groups refused")
	}
	if err := api.SetGroupRelease("1", "pause"); err == nil {
		t.Fatal("legacy pause offered as a group choice")
	}
}

// The archipelagos the policy gives, fixed whole: their islets there, none
// other joining them, their name and their cohabitation not changed; the
// archipelagos of the person, as many as she wants, beside them.
func TestArchipelagosOfThePolicy(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	api := NewAPI(a)
	a.setPolicy(policy.Policy{Archipelagos: map[string]policy.Archipelago{
		"travail": {Name: "Travail", Cohabitation: policy.CohabitationNone, Islets: []policy.IsletRef{{Key: "debian"}}},
		"jeux":    {Name: "Jeux", Cohabitation: policy.CohabitationStop, Islets: []policy.IsletRef{}},
	}})
	if a.environmentGroup("debian") != "travail" || a.environmentGroup("internet") != "1" || a.groupName("travail") != "Travail" || a.groupRelease("travail") != "none" || a.groupRelease("jeux") != "stop" {
		t.Fatalf("given: %s %s %q %q %q", a.environmentGroup("debian"), a.environmentGroup("internet"), a.groupName("travail"), a.groupRelease("travail"), a.groupRelease("jeux"))
	}
	if api.SetEnvironmentGroup("debian", "1") == nil || api.SetEnvironmentGroup("internet", "travail") == nil || api.SetEnvironmentGroup("internet", "jeux") == nil ||
		api.SetGroupName("travail", "Perso") == nil || api.SetGroupRelease("jeux", "standby") == nil {
		t.Fatal("changed against the policy")
	}
	if g, err := api.CreateGroup("Mes jeux", []string{"internet"}); err != nil || g != "2" || a.environmentGroup("internet") != "2" {
		t.Fatalf("a new archipelago of the person: %s, %v", g, err)
	}
	if got := a.knownGroups(); !slices.Equal(got, []string{"1", "2", "jeux", "travail"}) {
		t.Fatalf("known %v", got)
	}
	if groups, placed := a.groupPolicies(); !groups["travail"].Fixed || len(placed) != 1 || placed[0] != "debian" {
		t.Fatalf("for the interface: %+v %v", groups, placed)
	}
}

// An archipelago of the person fixed in the policy, then given back: its
// islets, imposed on the computer meanwhile, their order and its
// cohabitation kept.
func TestFixArchipelago(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	group, err := api.CreateGroup("Travail", []string{"internet", "debian"})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.SetGroupRelease(group, "none"); err != nil {
		t.Fatal(err)
	}
	// First on the home page, before the first archipelago.
	first := a.homeOrder()
	first.Groups = append([]string{group}, slices.DeleteFunc(slices.Clone(first.Groups), func(g string) bool { return g == group })...)
	if err := api.SetHomeOrder(first); err != nil {
		t.Fatal(err)
	}
	before, order := a.members(group), a.homeOrder()
	if order.Groups[0] != group {
		t.Fatalf("not first: %v", order.Groups)
	}
	if err := api.FixArchipelago(group, true, false); err != nil {
		t.Fatal(err)
	}
	p := a.policy()
	given, ok := p.Archipelagos["travail"]
	if !ok || given.Name != "Travail" || given.Cohabitation != policy.CohabitationNone || len(given.Islets) != 2 || len(p.Islets) != 0 {
		t.Fatalf("fixed: %s", agent.policy)
	}
	if a.environmentGroup("debian") != "travail" || !slices.Equal(a.members("travail"), before) || api.SetEnvironmentGroup("debian", "1") == nil {
		t.Fatalf("on the home page: %v %v", a.members("travail"), before)
	}
	if err := api.FixArchipelago("travail", false, false); err != nil {
		t.Fatal(err)
	}
	p = a.policy()
	if len(p.Archipelagos) != 0 || len(p.Islets) != 0 {
		t.Fatalf("given back: %s", agent.policy)
	}
	g := a.environmentGroup("debian")
	// The home page in the same order, the archipelago in its place.
	if now := a.homeOrder(); slices.Index(now.Groups, g) != slices.Index(order.Groups, group) || !slices.Equal(now.Environments, order.Environments) {
		t.Fatalf("order: %v, was %v", now, order)
	}
	if !policy.PersonArchipelago(g) || a.groupName(g) != "Travail" || a.groupRelease(g) != "none" || !slices.Equal(a.members(g), before) {
		t.Fatalf("the person's again: %s %q %q %v", g, a.groupName(g), a.groupRelease(g), a.members(g))
	}
}
