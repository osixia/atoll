package desktop

import (
	"log"
	"slices"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
)

// At the start, nothing left shown, the only islet opens on every screen
// (ARCHITECTURE.md 10.2), never as a screen is plugged in: a dock that comes
// back opened an islet the person had just closed. A screen plugged in while
// a single islet is shown takes it, as far as it may show on several.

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

// onlyIslet is the islet that opens at the start without having been left
// shown: the only one, when none was; empty otherwise. Left shown on a
// screen that is no longer there, it stays closed and keeps its screens.
func onlyIslet(islets []environments.Environment, shown []string) string {
	if len(islets) != 1 || slices.Contains(shown, islets[0].ID) {
		return ""
	}
	return islets[0].ID
}

// openOnlyIslet opens the only islet of the person on every screen when
// nothing was left shown, at the start; it tells whether it did.
func (a *App) openOnlyIslet() bool {
	id := onlyIslet(environments.List(), a.Preferences.Shown())
	if id == "" || len(a.shownIDs()) > 0 {
		return false
	}
	if err := a.setScreens(map[string][]string{id: a.everyScreen(id)}); err != nil {
		log.Printf("environments: only islet %s: %v", id, err)
		return false
	}
	if err := a.useEnvironment(id); err != nil {
		log.Printf("environments: only islet %s: %v", id, err)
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
