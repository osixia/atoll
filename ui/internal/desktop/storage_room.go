package desktop

import (
	"log"
	"slices"
)

// followRoom follows the islets osixia-atoll-agent pauses for want of room
// (ARCHITECTURE.md 11.2.3): one that was on a screen leaves it, and « À
// propos » opens to say why and what to do. An update, or an islet the policy
// requires, that waited for room is looked at again once one fits.
func (a *App) followRoom() {
	if a.Agent == nil {
		return
	}
	room := a.Agent.StorageRoom()
	paused := room.Paused
	a.mu.Lock()
	ctx := a.ctx
	fresh := newlyPaused(a.roomPaused, paused)
	a.roomPaused = paused
	fits := a.updateWaits && !room.UpdateWaits
	a.updateWaits = room.UpdateWaits
	a.mu.Unlock()
	if fits {
		a.wakeIsletUpdates()
		a.retryRequired()
	}
	if ctx == nil || len(fresh) == 0 {
		return
	}
	go func() {
		// Opened again by the person meanwhile: it stays.
		held := a.Agent.StorageRoom().Paused
		fresh = slices.DeleteFunc(fresh, func(id string) bool { return !slices.Contains(held, id) })
		if !a.Environments.Withdraw(ctx, fresh) {
			return
		}
		log.Printf("storage: %d islets paused for want of room, told", len(fresh))
		a.mu.Lock()
		there := a.visible && a.view == ViewFull && a.panel == "about"
		a.panel = "about"
		a.mu.Unlock()
		if !there {
			a.show(ViewFull)
		}
	}()
}

func newlyPaused(before, now []string) []string {
	return slices.DeleteFunc(slices.Clone(now), func(id string) bool { return slices.Contains(before, id) })
}
