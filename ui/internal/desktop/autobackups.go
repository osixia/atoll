package desktop

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/backups"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
)

// backupDates keeps the date of the last backup of each islet, for its
// card (ARCHITECTURE.md 11.2.5): read once, then after each change of its
// backups, never polled.
type backupDates struct {
	mu   sync.Mutex
	last map[string]int64
	read map[string]bool
}

// automaticBackups is what an islet does when it closes, as the policy
// bounds it (policy.AutomaticBackupsOf): imposed for this instance or for
// the whole computer, or chosen by the person, or proposed, or else on,
// keeping 5. imposed tells that the person may not change it.
func (a *App) automaticBackups(id string) (b policy.AutomaticBackups, imposed policy.BackupsImposed) {
	p := a.policy()
	chosen, ok := a.Preferences.EnvironmentBackups(id)
	return p.AutomaticBackupsOf(p.IsletOf(a.isletKey(id)), chosen, ok)
}

// SetEnvironmentBackups chooses whether an islet saves itself when it
// closes, and how many such points it keeps.
func (p *API) SetEnvironmentBackups(id string, enabled bool, keep int) error {
	e, ok := environments.Find(id)
	if !ok || !e.Backupable {
		return errors.New("Îlot inconnu.")
	}
	// Only what the policy leaves to the person changes.
	if now, imposed := p.app.automaticBackups(id); imposed.Enabled && enabled != now.Enabled || imposed.Keep && keep != now.Keep {
		return errImposed
	}
	err := p.app.Preferences.SetEnvironmentBackups(id, policy.AutomaticBackups{Enabled: enabled, Keep: keep})
	p.app.publishAll()
	return err
}

// lastBackups gives the date of the last backup of each islet, in
// milliseconds, 0 for none; those not read yet are read in the background.
func (a *App) lastBackups() map[string]int64 {
	d := &a.backupDates
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.read == nil {
		d.read, d.last = map[string]bool{}, map[string]int64{}
	}
	out := map[string]int64{}
	for _, e := range environments.List() {
		if !e.Backupable {
			continue
		}
		if !d.read[e.ID] {
			d.read[e.ID] = true
			go a.noteBackups(e.ID)
		}
		out[e.ID] = d.last[e.ID]
	}
	return out
}

// noteBackups reads again the date of the last backup of an islet.
func (a *App) noteBackups(id string) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	list, err := a.Environments.Backups(ctx, id)
	if err != nil {
		log.Printf("backups: %s: %v", id, err)
		return
	}
	// The date offered when the islet no longer opens: never that of the
	// state a restoration or a reset just replaced.
	last := backups.LastUseful(list.Points)
	d := &a.backupDates
	d.mu.Lock()
	changed := d.last[id] != last
	d.last[id] = last
	d.mu.Unlock()
	if changed {
		a.publishAll()
	}
}

// closedByPerson saves an islet the person just closed, when its automatic
// backups are on and its last one is not recent; meanwhile its card says
// so (OperationSaving). Never on a close of the computer, which it would
// delay.
func (a *App) closedByPerson(id string) {
	b, _ := a.automaticBackups(id)
	if !b.Enabled {
		return
	}
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		made, err := a.Environments.AutomaticBackup(ctx, id, b.Keep, time.Duration(a.computer().BackupIntervalHours())*time.Hour)
		if err != nil {
			log.Printf("backups: %s: automatic: %v", id, err)
		}
		if made || err != nil {
			a.noteBackups(id)
		}
	}()
}
