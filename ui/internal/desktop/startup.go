package desktop

import (
	"context"
	"errors"
	"log"
	"slices"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
)

// restore opens at startup what the user left shown (ARCHITECTURE.md 10.2):
// those environments with at least one of their screens still there, the
// others staying closed. Open successive groups only when those already
// opened permit cohabitation. Nothing open, the only islet on every
// screen, else the full interface on its home page.
func (a *App) restore(ctx context.Context) {
	a.mu.Lock()
	screens := slices.Clone(a.screens)
	a.mu.Unlock()
	ids := restorable(a.Preferences.Shown(), a.chosenScreens(screens), screens)
	var opened []string
	for _, id := range ids {
		if !a.canOpenTogether(append(slices.Clone(opened), id)) {
			log.Printf("environments: %s not opened at startup: incompatible groups", id)
			continue
		}
		end, err := a.Environments.Begin(id, environments.OperationOpening, a.Environments.Screens(id))
		if err != nil {
			log.Printf("environments: %s: %v", id, err)
			continue
		}
		err = a.prepare(ctx, id)
		if err == nil {
			err = a.Environments.Show(ctx, id)
		}
		end()
		if err != nil {
			log.Printf("environments: %s: %v", id, err)
		} else {
			opened = append(opened, id)
		}
	}
	// Nothing open: the only islet, on every screen, else the home page.
	if len(opened) == 0 && a.openOnlyIslet() {
		return
	}
	a.homeIfNothingShown(bar.Primary(screens))
}

// restorable keeps, of the environments shown when the station stopped,
// those known with at least one of their chosen screens there, or without a
// choice: they take every screen.
func restorable(shown []string, chosen map[string][]string, screens []bar.Screen) []string {
	var ids []string
	for _, id := range shown {
		if _, ok := environments.Find(id); !ok {
			continue
		}
		outputs := chosen[id]
		if len(outputs) == 0 || slices.ContainsFunc(outputs, func(o string) bool {
			return slices.ContainsFunc(screens, func(s bar.Screen) bool { return s.Name == o })
		}) {
			ids = append(ids, id)
		}
	}
	return ids
}

// rememberShown saves the environments shown, which open again at startup.
// It follows the actions of the user only, so that a shutdown, a VM that
// stops or a screen unplugged keeps what the user left.
func (a *App) rememberShown() {
	if err := a.Preferences.SetShown(a.shownIDs()); err != nil {
		log.Printf("environments: shown not saved: %v", err)
	}
}

var errNoIslet = errors.New("Îlot inconnu.")

var errImposed = errors.New("Ce réglage est fixé sur cet ordinateur.")

// Different groups may be open together only when both allow cohabitation.
func (a *App) canOpenTogether(ids []string) bool {
	for i, id := range ids {
		for _, previous := range ids[:i] {
			group := a.environmentGroup(previous)
			otherGroup := a.environmentGroup(id)
			if group == otherGroup {
				continue
			}
			first := environments.Release(a.groupRelease(group))
			second := environments.Release(a.groupRelease(otherGroup))
			if environments.CohabitationRelease(first, second) != environments.ReleaseNone {
				return false
			}
		}
	}
	return true
}
