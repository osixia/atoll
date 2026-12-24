package desktop

import (
	"context"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// organizationLink is how the exchanges with the MDM of the organisation
// go (ARCHITECTURE.md 7.3), nil without one.
func (a *App) organizationLink() *agentclient.MDMLink {
	if a.Agent == nil {
		return nil
	}
	link, managed := a.Agent.MDMLink()
	if !managed {
		return nil
	}
	return &link
}

// Synchronize asks osixia-atoll-agent for an exchange with the MDM now
// (« Synchroniser maintenant »): it refuses it without an MDM.
func (p *API) Synchronize() error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	err := p.app.Agent.SynchronizeMDM(ctx)
	p.app.publishAll()
	return err
}
