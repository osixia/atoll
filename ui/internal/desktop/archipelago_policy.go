package desktop

import (
	"errors"
	"fmt"
	"slices"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// An archipelago fixed whole in the policy (policy
// Archipelago), from the home page in the administrator mode: its name, its
// cohabitation, its islets in their order, each imposed on the computer
// too, so that every computer of the policy has them, fetched if needed.
// Opened again, it is the person's again, as it was. osixia-atoll-agent accepts the
// change in the administrator mode only, and decides the sends by it.

var errMadeHere = errors.New("ne peut pas encore partir dans la politique : cet ordinateur ne lui a pas encore donné de nom, réessayez dans un instant")

// FixArchipelago fixes the archipelago group of the person in the policy,
// or gives back that of the policy group to the person; erase, confirmed,
// has the islets it erases then go with their files (erasedByOpening),
// refused by osixia-atoll-agent without.
func (p *API) FixArchipelago(group string, fixed, erase bool) error {
	if fixed {
		return p.app.fixArchipelago(group)
	}
	return p.app.freeArchipelago(group, erase)
}

// cohabitationOf is the release r as the policy names it: a pause is a
// standby there.
func cohabitationOf(r string) policy.Cohabitation {
	switch environments.Release(r) {
	case environments.ReleaseNone:
		return policy.CohabitationNone
	case environments.ReleaseStop:
		return policy.CohabitationStop
	}
	return policy.CohabitationStandby
}

// members are the islets of the archipelago g, in their order on the home
// page.
func (a *App) members(g string) []string {
	var ids []string
	for _, id := range a.homeOrder().Environments {
		if a.environmentGroup(id) == g {
			ids = append(ids, id)
		}
	}
	return ids
}

func (a *App) fixArchipelago(group string) error {
	if !policy.PersonArchipelago(group) || !slices.Contains(a.knownGroups(), group) {
		return errors.New("Archipel inconnu.")
	}
	ids := a.members(group)
	refs := make([]policy.IsletRef, 0, len(ids))
	for _, id := range ids {
		n := a.isletKey(id)
		if n.Key == "" {
			e, _ := environments.Find(id)
			return fmt.Errorf("« %s » %s.", e.Name, errMadeHere)
		}
		refs = append(refs, policy.IsletRef{Key: n.Key, Image: n.Image})
	}
	name, release, before := a.groupName(group), a.groupRelease(group), a.homeOrder()
	var key string
	if err := a.editPolicy(func(c *policy.Policy) error {
		key = c.NewArchipelagoKey(name)
		if c.Archipelagos == nil {
			c.Archipelagos = map[string]policy.Archipelago{}
		}
		c.Archipelagos[key] = policy.Archipelago{Name: name, Cohabitation: cohabitationOf(release), Islets: refs}
		// Every computer of the policy has them; an islet of base is on
		// every one already.
		if c.Islets == nil {
			c.Islets = map[string]policy.Islet{}
		}
		for _, r := range refs {
			if r.Image == "" {
				continue
			}
			i := c.Islets[r.Key]
			i.Image, i.Installed = r.Image, &policy.Setting[bool]{Value: true, Imposed: true}
			c.Islets[r.Key] = i
		}
		return nil
	}); err != nil {
		return err
	}
	// In its place on the home page.
	a.keepHomeOrder(before, group, key)
	a.emit("environments:changed", nil)
	go a.tellArchipelagos()
	return nil
}

func (a *App) freeArchipelago(key string, erase bool) error {
	was := a.policy()
	given, ok := was.Archipelagos[key]
	if !ok {
		return errors.New("Archipel inconnu.")
	}
	ids, before := a.members(key), a.homeOrder()
	edit := a.editPolicy
	if erase {
		erased := a.erasedByOpening(was, given)
		ids = slices.DeleteFunc(ids, func(id string) bool { return slices.Contains(erased, id) })
		edit = a.editPolicyErasing
	}
	if err := edit(func(c *policy.Policy) error {
		delete(c.Archipelagos, key)
		// Their presence was imposed with the archipelago: no longer.
		for _, r := range given.Islets {
			i, ok := c.Islets[r.Key]
			if !ok || r.Image == "" || i.Image != r.Image {
				continue
			}
			i.Installed = nil
			if i == (policy.Islet{Image: i.Image}) {
				delete(c.Islets, r.Key)
			} else {
				c.Islets[r.Key] = i
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if len(ids) == 0 {
		// Every islet of it leaves: so does it.
		a.emit("environments:changed", nil)
		go a.tellArchipelagos()
		return nil
	}
	// The person's again, as it was: its islets, their order, its name, its
	// cohabitation.
	group, err := a.Preferences.CreateGroup(given.Name, ids, catalogIDs(), before.Groups)
	if err != nil {
		return err
	}
	if err := a.Preferences.SetGroupRelease(group, string(given.Cohabitation)); err != nil {
		return err
	}
	a.keepHomeOrder(before, key, group)
	a.emit("environments:changed", nil)
	go a.tellArchipelagos()
	return nil
}

func catalogIDs() []string {
	var ids []string
	for _, e := range environments.List() {
		ids = append(ids, e.ID)
	}
	return ids
}

// keepHomeOrder saves the order of the home page before, the archipelago
// from under its new identifier to in its place: the identifier changes as
// it enters the policy or leaves it, its place does not.
func (a *App) keepHomeOrder(before preferences.HomeOrder, from, to string) {
	groups := slices.Clone(before.Groups)
	if i := slices.Index(groups, from); i >= 0 {
		groups[i] = to
	}
	_ = a.Preferences.SetHomeOrder(preferences.HomeOrder{Groups: groups, Environments: slices.Clone(before.Environments)})
}

// fixedOrder puts the islets of each archipelago of the policy, in order,
// in the places its islets have in ids.
func (a *App) fixedOrder(ids []string) []string {
	p := a.policy()
	for g, given := range p.Archipelagos {
		var places []int
		for i, id := range ids {
			if a.environmentGroup(id) == g {
				places = append(places, i)
			}
		}
		var listed []string
		for _, r := range given.Islets {
			for _, id := range ids {
				if a.isletKey(id) == r.Named() && !slices.Contains(listed, id) {
					listed = append(listed, id)
				}
			}
		}
		for i, place := range places {
			if i < len(listed) {
				ids[place] = listed[i]
			}
		}
	}
	return ids
}
