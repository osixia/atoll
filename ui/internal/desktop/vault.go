package desktop

import (
	"errors"
	"log"

	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/personal"
)

// vault is the vault of the person (ARCHITECTURE.md 6.0.1), for the page
// Protection.
func (a *App) vault() agentclient.Vault {
	if a.Agent == nil {
		return agentclient.Vault{}
	}
	return a.Agent.Vault()
}

// ProtectSpace closes the islets open, as the person accepted, then starts
// the interface again on the window of the vault (cmd/osixia-atoll-ui
// vault.go), where the person chooses their secret; their islets then move
// into it, none open to stop the move halfway.
func (p *API) ProtectSpace() error {
	v := p.app.vault()
	if !v.Available || v.Exists {
		return errors.New("Votre espace est déjà protégé, ou cet ordinateur ne le permet pas.")
	}
	p.app.mu.Lock()
	ctx := p.app.ctx
	p.app.mu.Unlock()
	if err := p.app.closeAll(ctx, false); err != nil {
		log.Printf("vault: islets not closed before protecting the space: %v", err)
		return errors.New("Un îlot ne s’est pas fermé. Fermez-le depuis l’accueil, puis réessayez.")
	}
	if err := personal.SaveChoice(personal.Choice{Wanted: true}); err != nil {
		return errors.New("Votre choix n’a pas pu être enregistré. Réessayez.")
	}
	p.app.restarting.Store(true)
	go p.app.Quit()
	return nil
}

// Restarting tells that the interface quits to start again in place of
// itself (ProtectSpace).
func (a *App) Restarting() bool { return a.restarting.Load() }
