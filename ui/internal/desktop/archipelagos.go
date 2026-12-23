package desktop

import (
	"context"
	"errors"
	"log"
	"maps"
	"slices"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"google.golang.org/protobuf/proto"
)

// archipelagos are those of the person as osixia-atoll-agent keeps them, by
// identifier (ARCHITECTURE.md 10.2, 12.11): the archipelago of each islet
// out of the first, and those that let others stay open beside them.
// osixia-atoll-agent refuses with them a send between two islets kept apart; this
// interface still closes or puts in standby those of another archipelago
// when one opens.
func (a *App) archipelagos() *agentv1.Archipelagos {
	out := &agentv1.Archipelagos{Islets: map[string]string{}}
	for _, e := range environments.List() {
		if g := a.environmentGroup(e.ID); g != policy.DefaultArchipelago {
			out.Islets[e.ID] = g
		}
	}
	for _, g := range a.knownGroups() {
		if environments.Release(a.groupRelease(g)) == environments.ReleaseNone {
			out.Open = append(out.Open, g)
		}
	}
	return out
}

// knownGroups are the archipelagos there are: those of the islets here and
// those the policy gives, in the order of their identifiers.
func (a *App) knownGroups() []string {
	known := map[string]bool{policy.DefaultArchipelago: true}
	for _, e := range environments.List() {
		known[a.environmentGroup(e.ID)] = true
	}
	for g := range a.policy().Archipelagos {
		known[g] = true
	}
	return slices.SortedFunc(maps.Keys(known), compareGroups)
}

// compareGroups orders the archipelagos: those of the person by their
// number, then those of the policy by their key.
func compareGroups(x, y string) int {
	px, py := policy.PersonArchipelago(x), policy.PersonArchipelago(y)
	switch {
	case px && py && len(x) != len(y):
		return len(x) - len(y)
	case px != py && px:
		return -1
	case px != py:
		return 1
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// tellArchipelagos gives osixia-atoll-agent the archipelagos when it does not keep
// those of this interface yet: after a change here, or when it starts.
func (a *App) tellArchipelagos() {
	if a.Agent == nil {
		return
	}
	want := a.archipelagos()
	if have, known := a.Agent.Archipelagos(); !known || proto.Equal(have, want) {
		// Not known: the agent has not answered yet, or is too old to keep
		// them; the next answer tells.
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Agent.SetArchipelagos(ctx, want); err != nil {
		log.Printf("archipelagos: not told to the agent: %v", err)
	}
}

// environmentGroup gives the archipelago of id as the policy bounds it
// (policy.ArchipelagoOf): the archipelago of the policy that holds it,
// else what the person chose, else the first.
func (a *App) environmentGroup(id string) string {
	chosen, ok := a.Preferences.EnvironmentGroupChosen(id)
	if !ok {
		chosen = policy.DefaultArchipelago
	}
	return a.policy().ArchipelagoOf(a.isletKey(id), chosen)
}

// groupRelease gives the cohabitation of the archipelago g: that of the
// policy for one of its own, else what the person chose.
func (a *App) groupRelease(g string) string {
	return string(a.policy().CohabitationOf(g, policy.Cohabitation(a.Preferences.GroupRelease(g))))
}

// groupName gives the name of the archipelago g: that of the policy for
// one of its own, else the person's.
func (a *App) groupName(g string) string {
	if given, ok := a.policy().Archipelagos[g]; ok {
		return given.Name
	}
	if !policy.PersonArchipelago(g) {
		return g
	}
	return a.Preferences.GroupName(g)
}

// GroupPolicy is what the policy fixes of an archipelago it gives, for the
// interface: its name, its cohabitation, its members.
type GroupPolicy struct {
	NameImposed         bool `json:"nameImposed"`
	CohabitationImposed bool `json:"cohabitationImposed"`
	Fixed               bool `json:"fixed"`
	// Erased are the islets, by identifier, erased with their files when it
	// is opened again (withdrawn.go).
	Erased []string `json:"erased,omitempty"`
}

// groupPolicies gives it for each archipelago the policy gives, and the
// islets whose archipelago it imposes.
func (a *App) groupPolicies() (map[string]GroupPolicy, []string) {
	p := a.policy()
	groups := map[string]GroupPolicy{}
	// One of the policy is fixed whole.
	for g, given := range p.Archipelagos {
		groups[g] = GroupPolicy{NameImposed: true, CohabitationImposed: true, Fixed: true, Erased: a.erasedByOpening(p, given)}
	}
	placed := []string{}
	for _, e := range environments.List() {
		if p.ArchipelagoImposed(a.isletKey(e.ID)) {
			placed = append(placed, e.ID)
		}
	}
	return groups, placed
}

var errArchipelagoImposed = errors.New("L’archipel de cet îlot est fixé sur cet ordinateur.")
