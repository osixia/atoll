package desktop

import (
	"context"
	"time"

	"github.com/osixia/atoll/ui/internal/agentclient"
)

// The erasing of this computer (ARCHITECTURE.md 6.0, « Effacer cet
// ordinateur ») is osixia-atoll-agent's: the interface asks it, then shows
// the shutdown it leads.

func (a *App) computerErase() *agentclient.ComputerErase {
	if a.Agent == nil {
		return nil
	}
	return a.Agent.ComputerErase()
}

// EraseComputer erases this computer for good; code is the administrator
// code, empty where there is none.
func (p *API) EraseComputer(code string) error {
	// Longer than what osixia-atoll-agent gives the preparation.
	err := p.adminCallFor(45*time.Second, func(ctx context.Context) error { return p.app.Agent.EraseComputer(ctx, code) })
	if err == nil {
		p.app.show(ViewFull)
	}
	return err
}
