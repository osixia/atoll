package desktop

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// assistanceSpacing is the least time between two requests for assistance
// of the person (ARCHITECTURE.md 7.3, « Demande d’assistance »): a comfort
// for her organization, never a protection.
const assistanceSpacing = 5 * time.Minute

var errAssistanceSoon = errors.New("Vous venez de demander de l’aide. Attendez quelques minutes avant d’envoyer une autre demande.")

// assistanceRequests spaces them.
type assistanceRequests struct {
	mu   sync.Mutex
	last time.Time
}

// ask lets send go unless the last one kept is too recent.
func (r *assistanceRequests) ask(now time.Time, send func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.last.IsZero() && now.Sub(r.last) < assistanceSpacing {
		return errAssistanceSoon
	}
	if err := send(); err != nil {
		return err
	}
	r.last = now
	return nil
}

func (a *App) organizationAssistance() agentclient.Assistance {
	if a.Agent == nil {
		return agentclient.Assistance{}
	}
	return a.Agent.Assistance()
}

// AskAssistance gives text to osixia-atoll-agent for the organization of
// the person: State.OrganizationAssistance tells when it left.
func (p *API) AskAssistance(text string) error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	err := p.app.assistance.ask(time.Now(), func() error {
		ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
		defer cancel()
		return p.app.Agent.AskAssistance(ctx, text)
	})
	p.app.publishAll()
	return err
}
