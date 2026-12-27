package desktop

import (
	"context"
	"errors"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
)

// The islets the policy refuses, or brought and no longer imposes, and has erased
// (ARCHITECTURE.md 8.5): osixia-atoll-agent decides it, closes them and
// erases them; the interface forgets what it kept of them and tells the
// person, until they have seen it.

// WithdrawnIslet is one of them: Name, empty once unknown; Organization,
// by the MDM, otherwise by the administrator; Removed, once erased.
type WithdrawnIslet struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Organization bool   `json:"organization"`
	Removed      bool   `json:"removed"`
}

type withdrawnNames struct {
	mu    sync.Mutex
	names map[string]string
	// forgetting serializes the forgetting of what was erased.
	forgetting sync.Mutex
}

// withdrawnIslets gives them for the state.
func (a *App) withdrawnIslets() []WithdrawnIslet {
	list := []WithdrawnIslet{}
	if a.Agent == nil {
		return list
	}
	a.withdrawn.mu.Lock()
	defer a.withdrawn.mu.Unlock()
	for _, w := range a.Agent.IsletWithdrawals() {
		name := a.withdrawn.names[w.ID]
		if e, ok := environments.Find(w.ID); ok {
			name = e.Name
		}
		list = append(list, WithdrawnIslet{ID: w.ID, Name: name, Organization: w.Organization, Removed: w.Removed})
	}
	return list
}

// isletsWithdrawn follows a change of what the agent says of them.
func (a *App) isletsWithdrawn() {
	go func() {
		a.forgetWithdrawn()
		a.emit("environments:changed", nil)
		// One that starts to leave no longer waits for the person.
		if slices.ContainsFunc(a.requiredIslets(), func(r RequiredIslet) bool { return r.State == requiredBlocked }) {
			a.installRequired()
		}
	}()
}

// forgetWithdrawn forgets what the interface kept of the islets the agent
// erased: their settings, their place, their file. Nothing is asked of the
// agent, which erased the rest.
func (a *App) forgetWithdrawn() {
	if a.Agent == nil || a.Islets == nil {
		return
	}
	a.withdrawn.forgetting.Lock()
	defer a.withdrawn.forgetting.Unlock()
	forgotten := false
	for _, w := range a.Agent.IsletWithdrawals() {
		if !w.Removed {
			continue
		}
		done, err := a.forgetErased(w)
		if err != nil {
			log.Printf("islets: %s, withdrawn: %v", w.ID, err)
		}
		forgotten = forgotten || done
	}
	if !forgotten {
		return
	}
	environments.SetImported(a.Islets.List())
	a.Environments.Refresh(context.Background())
	a.publishAll()
	// One the policy requires may have waited for its place.
	a.installRequired()
}

func (a *App) forgetErased(w agentclient.IsletWithdrawal) (bool, error) {
	records := a.Islets.List()
	i := slices.IndexFunc(records, func(r islets.Record) bool { return r.ID == w.ID })
	if i < 0 {
		return false, nil
	}
	a.withdrawn.mu.Lock()
	if a.withdrawn.names == nil {
		a.withdrawn.names = map[string]string{}
	}
	a.withdrawn.names[w.ID] = records[i].Name
	a.withdrawn.mu.Unlock()
	if err := a.Preferences.Forget(w.ID); err != nil {
		return false, err
	}
	if host, ok := a.Settings.(interface{ ForgetIslet(string) }); ok {
		host.ForgetIslet(w.ID)
	}
	if err := a.Islets.Forget(w.ID); err != nil {
		return false, err
	}
	environments.Forget(w.ID)
	return true, nil
}

// SeeWithdrawnIslet tells that the person has seen that the islet id is
// gone: no longer said.
func (p *API) SeeWithdrawnIslet(id string) error {
	a := p.app
	if a.Agent == nil {
		return errNoAgent
	}
	// Its file never outlives what says it is gone.
	a.forgetWithdrawn()
	if a.Islets != nil && slices.ContainsFunc(a.Islets.List(), func(r islets.Record) bool { return r.ID == id }) {
		return errors.New("Cet îlot n’est pas encore retiré. Réessayez dans un instant.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Agent.IsletWithdrawalSeen(ctx, id); err != nil {
		return err
	}
	a.withdrawn.mu.Lock()
	delete(a.withdrawn.names, id)
	a.withdrawn.mu.Unlock()
	a.emit("environments:changed", nil)
	return nil
}

// erasedByOpening are the islets, by identifier, erased if the archipelago
// given is opened again under the policy now: those the policy brought,
// imposed with it, when islets may not be added or removed. osixia-atoll-agent
// decides it again.
func (a *App) erasedByOpening(p policy.Policy, given policy.Archipelago) []string {
	if a.Agent == nil || !p.IsletChangesRefused() {
		return nil
	}
	var ids []string
	for _, id := range a.Agent.IsletsByPolicy() {
		n := a.isletKey(id)
		if n.Key != "" && p.RequiresKey(n.Key) && slices.ContainsFunc(given.Islets, func(r policy.IsletRef) bool {
			return r.Key == n.Key && r.Image != "" && p.Islets[r.Key].Image == r.Image
		}) {
			ids = append(ids, id)
		}
	}
	return ids
}
