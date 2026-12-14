package desktop

import (
	"errors"
	"log"
	"slices"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// The islet by default (defaultIslet) opens on every screen at the start
// when nothing was left shown (ARCHITECTURE.md 10.2), never as a screen is
// plugged in: a dock that comes back opened an islet the person had just
// closed (19 novembre 2026). A screen plugged in while a single islet is
// shown takes it, as far as it may show on several.

// defaultIslet is the islet by default that applies, empty for none: the
// policy's when it imposes it, else the person's once she chose, else the
// one the policy proposes. One of the policy this computer lacks is none.
func (a *App) defaultIslet() string {
	p := a.policy()
	given := p.DefaultIslet
	if !policy.Imposed(given, p.Imposed) && a.Preferences.Chosen(preferences.ChosenDefaultIslet) {
		if id := a.Preferences.DefaultIslet(); id != "" {
			if _, ok := environments.Find(id); ok {
				return id
			}
		}
		return ""
	}
	if given == nil {
		return ""
	}
	return a.islet(given.Value)
}

// islet is the islet ref names here, empty for none.
func (a *App) islet(ref policy.IsletRef) string {
	for _, e := range environments.List() {
		if a.isletKey(e.ID) == ref.Named() {
			return e.ID
		}
	}
	return ""
}

// everyScreen are the screens id may show on: all of them, the primary
// first, as many as it may.
func (a *App) everyScreen(id string) []string {
	a.mu.Lock()
	screens := slices.Clone(a.screens)
	a.mu.Unlock()
	names := bar.Order(screens)
	if n := a.screenLimits()[id]; n > 0 && len(names) > n {
		names = names[:n]
	}
	return names
}

// openByDefault opens the islet by default on every screen when nothing is
// shown anywhere, at the start; it tells whether it did.
func (a *App) openByDefault() bool {
	id := a.defaultIslet()
	if id == "" || len(a.shownIDs()) > 0 {
		return false
	}
	if err := a.setScreens(map[string][]string{id: a.everyScreen(id)}); err != nil {
		log.Printf("environments: islet by default %s: %v", id, err)
		return false
	}
	if err := a.useEnvironment(id); err != nil {
		log.Printf("environments: islet by default %s: %v", id, err)
		return false
	}
	return true
}

// screensAdded follows screens plugged in (added, by name): a single islet
// shown takes those it did not have (extended); nothing shown, they show
// their backdrop.
func (a *App) screensAdded(added []string) {
	if len(added) == 0 {
		return
	}
	shown := a.shownIDs()
	if len(shown) != 1 {
		return
	}
	id := shown[0]
	a.follow.Lock()
	defer a.follow.Unlock()
	a.mu.Lock()
	screens := slices.Clone(a.screens)
	a.mu.Unlock()
	next, ok := extended(a.Preferences.EnvironmentScreens()[id], screens, added, a.screenLimits()[id])
	if !ok {
		return
	}
	if err := a.applyScreens(screens, map[string][]string{id: next}); err != nil {
		log.Printf("environments: %s on the screens plugged in: %v", id, err)
	}
}

var errNoIslet = errors.New("Îlot inconnu.")

// SetDefaultIslet chooses the islet by default of the person, empty for
// none, unless the policy imposes its own.
func (p *API) SetDefaultIslet(id string) error {
	if id != "" {
		if _, ok := environments.Find(id); !ok {
			return errNoIslet
		}
	}
	if pol := p.app.policy(); policy.Imposed(pol.DefaultIslet, pol.Imposed) {
		return errImposed
	}
	err := p.app.Preferences.SetDefaultIslet(id)
	p.app.publishAll()
	return err
}

// refOf names the islet id in the policy, nil for none; an islet made on
// this computer, that no other would find, may not be named.
func (a *App) refOf(id string) (*policy.IsletRef, error) {
	if id == "" {
		return nil, nil
	}
	if _, ok := environments.Find(id); !ok {
		return nil, errNoIslet
	}
	n := a.isletKey(id)
	if n.Key == "" {
		return nil, errors.New("Cet îlot a été fait sur cet ordinateur, sans image qu’un autre ordinateur pourrait retrouver : il ne peut pas être l’îlot par défaut de la politique.")
	}
	return &policy.IsletRef{Key: n.Key, Image: n.Image}, nil
}

// SetPolicyDefaultIslet, in the administrator mode, gives the islet id
// as the one by default of this computer and of its policy, imposed if it
// was, else the default of the person; empty, none.
func (p *API) SetPolicyDefaultIslet(id string) error {
	ref, err := p.app.refOf(id)
	if err != nil {
		return err
	}
	if err := p.app.editPolicy(func(c *policy.Policy) error {
		imposed := c.DefaultIslet != nil && c.DefaultIslet.Imposed
		c.DefaultIslet = nil
		if ref != nil {
			c.DefaultIslet = &policy.Setting[policy.IsletRef]{Value: *ref, Imposed: imposed}
		}
		return nil
	}); err != nil {
		return err
	}
	// Here too, as the administrator sets it.
	return p.app.Preferences.SetDefaultIslet(id)
}

// fixDefaultIslet imposes the islet by default as it is now, or proposes it
// only; none, the policy gives none.
func (p *API) fixDefaultIslet(imposed bool) error {
	ref, err := p.app.refOf(p.app.defaultIslet())
	if err != nil {
		return err
	}
	return p.app.editPolicy(func(c *policy.Policy) error {
		c.DefaultIslet = nil
		if ref != nil {
			c.DefaultIslet = &policy.Setting[policy.IsletRef]{Value: *ref, Imposed: imposed}
		}
		return nil
	})
}

// The screens chosen for an islet are kept by the screen itself (its key,
// display.Key: make, model, serial number), as the primary screen of the
// computer is: the connector of a screen of a dock (DVI-I-3) may change from
// one start to the next. A screen without a key of its own, or whose key
// another screen plugged in shares, is kept by its connector.

// screenRef is how a screen plugged in, by connector, is kept.
func screenRef(screens []bar.Screen, name string) string {
	i := slices.IndexFunc(screens, func(s bar.Screen) bool { return s.Name == name })
	if i < 0 {
		return name
	}
	key := screens[i].Key
	if key == "" || keyShared(screens, key) {
		return name
	}
	return key
}

// keyShared tells whether several screens plugged in give the same key.
func keyShared(screens []bar.Screen, key string) bool {
	n := 0
	for _, s := range screens {
		if s.Key == key {
			n++
		}
	}
	return n > 1
}

// screenRefs keeps the screens of each change, by connector.
func screenRefs(screens []bar.Screen, changes map[string][]string) map[string][]string {
	refs := map[string][]string{}
	for id, outputs := range changes {
		for _, o := range outputs {
			refs[id] = append(refs[id], screenRef(screens, o))
		}
	}
	return refs
}

// resolveScreens gives the screens chosen for each islet (refs, as kept) by
// the connector of the screen plugged in they name; one absent stays as it
// is kept, matching no screen, so that an islet whose screens are all
// unplugged is still told from one without a choice (layout).
func resolveScreens(screens []bar.Screen, refs map[string][]string) map[string][]string {
	chosen := map[string][]string{}
	for id, list := range refs {
		var names []string
		for _, ref := range list {
			name := ref
			if i := slices.IndexFunc(screens, func(s bar.Screen) bool { return s.Key == ref && !keyShared(screens, ref) }); i >= 0 {
				name = screens[i].Name
			}
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		chosen[id] = names
	}
	return chosen
}

// chosenScreens gives the screens chosen for each islet among screens, by
// connector.
func (a *App) chosenScreens(screens []bar.Screen) map[string][]string {
	return resolveScreens(screens, a.Preferences.EnvironmentScreens())
}

// extended adds to the screens chosen for an islet (refs, as kept) the
// screens plugged in (added, by connector) it did not have, after them, as
// many as it may show on (limit, 0 for all). Those it had come back to
// their place, its primary screen first: an islet opened at the start on
// the screen of the computer, before those of the dock, saved them after it
// and lost its primary screen (19 novembre 2026). Without a choice, it
// takes every screen already: nothing to add.
func extended(refs []string, screens []bar.Screen, added []string, limit int) ([]string, bool) {
	if len(refs) == 0 {
		return nil, false
	}
	chosen := resolveScreens(screens, map[string][]string{"": refs})[""]
	plugged := 0
	for _, name := range chosen {
		if slices.ContainsFunc(screens, func(s bar.Screen) bool { return s.Name == name }) {
			plugged++
		}
	}
	next := slices.Clone(refs)
	for _, name := range added {
		if limit > 0 && plugged >= limit {
			break
		}
		if slices.Contains(chosen, name) || !slices.ContainsFunc(screens, func(s bar.Screen) bool { return s.Name == name }) {
			continue
		}
		next = append(next, screenRef(screens, name))
		plugged++
	}
	return next, len(next) > len(refs)
}
