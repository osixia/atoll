package desktop

import (
	"errors"
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/preferences"
)

func homeApp(t *testing.T) *App {
	t.Helper()
	a := &App{Preferences: preferences.Load("")}
	if err := a.Preferences.SetEnvironmentGroup("internet", "2"); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestHomeOrderPolicyDefaultsAndOverrides(t *testing.T) {
	a := homeApp(t)
	a.changePolicy(func(p *policy.Policy) {
		p.HomeGroupOrder = &policy.Setting[policy.HomeGroupOrder]{Value: policy.HomeGroupOrder{"2", "1"}}
	})
	a.changePolicy(func(p *policy.Policy) {
		p.HomeEnvironmentOrder = &policy.Setting[policy.HomeEnvironmentOrder]{Value: policy.HomeEnvironmentOrder{"internet", "ubuntu"}}
	})
	got := a.homeOrder()
	if !slices.Equal(got.Groups, []string{"2", "1"}) || !slices.Equal(got.Environments, []string{"internet", "ubuntu", "debian", "windows"}) {
		t.Fatalf("policy defaults not used: %+v", got)
	}
	user := preferences.HomeOrder{Groups: []string{"1", "2"}, Environments: []string{"debian", "internet", "ubuntu", "windows"}}
	if err := NewAPI(a).SetHomeOrder(user); err != nil {
		t.Fatal(err)
	}
	if got := a.homeOrder(); !slices.Equal(got.Groups, user.Groups) || !slices.Equal(got.Environments, user.Environments) {
		t.Fatalf("user order not applied: %+v", got)
	}
	// Policy enforcement does not destroy an earlier user preference.
	a.changePolicy(func(p *policy.Policy) { p.Imposed = true })
	if !slices.Equal(a.homeOrder().Groups, []string{"2", "1"}) {
		t.Fatal("whole-policy lock ignored")
	}
	a.changePolicy(func(p *policy.Policy) { p.Imposed = false })
	if !slices.Equal(a.homeOrder().Groups, user.Groups) {
		t.Fatal("unlock lost the user's preference")
	}
}

// The order of the archipelagos imposed is kept; that of the islets the
// policy gives, even imposed, is a proposal only: the islets of an
// archipelago are fixed with it, never apart.
func TestHomeOrderLocksAreIndependentAndEnforced(t *testing.T) {
	a := homeApp(t)
	a.changePolicy(func(p *policy.Policy) {
		p.HomeGroupOrder = &policy.Setting[policy.HomeGroupOrder]{Value: policy.HomeGroupOrder{"2"}, Imposed: true}
		p.HomeEnvironmentOrder = &policy.Setting[policy.HomeEnvironmentOrder]{Value: policy.HomeEnvironmentOrder{"internet"}, Imposed: true}
	})
	api := NewAPI(a)
	current := a.homeOrder()
	change := preferences.HomeOrder{Groups: slices.Clone(current.Groups), Environments: slices.Clone(current.Environments)}
	slices.Reverse(change.Groups)
	if err := api.SetHomeOrder(change); !errors.Is(err, errImposed) {
		t.Fatalf("locked order of the archipelagos accepted: %v", err)
	}
	if a.homeOrderImposed().Environments {
		t.Fatal("the order of the islets imposed apart from an archipelago")
	}
	change = preferences.HomeOrder{Groups: slices.Clone(current.Groups), Environments: slices.Clone(current.Environments)}
	slices.Reverse(change.Environments)
	if err := api.SetHomeOrder(change); err != nil || !slices.Equal(a.homeOrder().Environments, change.Environments) {
		t.Fatalf("the islets not moved: %v", err)
	}
	if a.Preferences.EnvironmentGroup("internet") != "2" {
		t.Fatal("sorting reassigned an environment")
	}
}

func TestHomeOrderCatalogChangesAndInputValidation(t *testing.T) {
	a := homeApp(t)
	if err := a.Preferences.SetHomeOrder(preferences.HomeOrder{Groups: []string{"4", "2"}, Environments: []string{"retired", "ubuntu"}}); err != nil {
		t.Fatal(err)
	}
	got := a.homeOrder()
	if !slices.Equal(got.Groups, []string{"2", "1"}) || !slices.Equal(got.Environments, []string{"ubuntu", "debian", "windows", "internet"}) {
		t.Fatalf("catalog changes not handled: %+v", got)
	}
	if err := NewAPI(a).SetHomeOrder(preferences.HomeOrder{Environments: []string{"unknown"}}); err == nil {
		t.Fatal("unknown environment accepted")
	}
	if err := NewAPI(a).SetHomeOrder(preferences.HomeOrder{Groups: []string{"1", "1"}}); err == nil {
		t.Fatal("duplicate group accepted")
	}
	a.setPolicy(policy.Policy{Imposed: true})
	if locks := a.homeOrderImposed(); locks.Groups || locks.Environments {
		t.Fatal("absent policy values were imposed")
	}
}

func TestNewGroupFollowsExistingDisplayOrder(t *testing.T) {
	for _, tc := range []struct {
		name     string
		internet string
		saved    []string
		policy   []string
		want     []string
	}{
		{"reused slot", "1", []string{"2", "1"}, nil, []string{"1", "2"}},
		{"personal order", "3", []string{"2", "3", "1"}, nil, []string{"3", "1", "2"}},
		{"proposed order", "3", nil, []string{"3", "1"}, []string{"3", "1", "2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &App{Preferences: preferences.Load("")}
			if err := a.Preferences.SetEnvironmentGroup("internet", tc.internet); err != nil {
				t.Fatal(err)
			}
			if err := a.Preferences.SetHomeOrder(preferences.HomeOrder{Groups: tc.saved}); err != nil {
				t.Fatal(err)
			}
			if tc.policy != nil {
				a.changePolicy(func(p *policy.Policy) { p.HomeGroupOrder = &policy.Setting[policy.HomeGroupOrder]{Value: tc.policy} })
			}
			group, err := NewAPI(a).CreateGroup("", []string{"ubuntu"})
			if err != nil || group != "2" {
				t.Fatalf("create: %s, %v", group, err)
			}
			if got := a.homeOrder().Groups; !slices.Equal(got, tc.want) {
				t.Fatalf("new archipelago moved ahead of existing ones: got %v, want %v", got, tc.want)
			}
		})
	}
}

// An islet added goes to the archipelago it was asked from; gone, unknown or
// the policy's, it stays in the first one.
func TestPlaceAdded(t *testing.T) {
	a := homeApp(t)
	a.placeAdded("debian", "2")
	a.placeAdded("", "2")
	if g := a.environmentGroup("debian"); g != "2" {
		t.Fatalf("added in the archipelago %s", g)
	}
	a.changePolicy(func(p *policy.Policy) {
		p.Archipelagos = map[string]policy.Archipelago{"travail": {Name: "Travail"}}
	})
	for _, group := range []string{"", "9", "travail"} {
		a.placeAdded("windows", group)
		if g := a.environmentGroup("windows"); g != policy.DefaultArchipelago {
			t.Fatalf("asked in %q: archipelago %s", group, g)
		}
	}
}
