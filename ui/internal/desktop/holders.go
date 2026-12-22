package desktop

import (
	"context"
	"fmt"
	"log"

	"github.com/osixia/atoll/ui/internal/agentclient"
)

// Who holds each function, the computer or its system VM (ARCHITECTURE.md
// 11.6.5), is osixia-atoll-agent's: the interface shows it, proposes, and passes on
// the confirmation of the person.

func (a *App) holdings() []agentclient.Holding {
	if a.Agent == nil {
		return nil
	}
	return a.Agent.Holdings()
}

// firmware is what osixia-atoll-agent read of the protections of the
// firmware, nil without it.
func (a *App) firmware() *agentclient.Firmware {
	if a.Agent == nil {
		return nil
	}
	return a.Agent.Firmware()
}

// unsupportedLinux tells that osixia-atoll-agent found the distribution of
// the Linux undeclared by this version (ARCHITECTURE.md 13.3).
func (a *App) unsupportedLinux() bool {
	return a.Agent != nil && a.Agent.DistributionUndeclared()
}

// TryGroup gives the functions of group (network, devices) to holder (vm or
// computer), step after step; the USB devices are given back by
// themselves unless ConfirmHolder within 30 s.
func (p *API) TryGroup(group, holder string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.TryGroup(ctx, group, holder) })
}

// ConfirmHolder keeps the trial of function.
func (p *API) ConfirmHolder(function string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.ConfirmHolder(ctx, function) })
}

// RevertHolder ends the trial of function at once.
func (p *API) RevertHolder(function string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.RevertHolder(ctx, function) })
}

// RetryHolder lets the VM of function hold it again after its failures.
func (p *API) RetryHolder(function string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.RetryHolder(ctx, function) })
}

// followTrial shows the confirmation of a change that just began to wait
// for it, wherever the person is: the page Protection opens if it does not
// show (ARCHITECTURE.md 11.6.5), the question asked when it arises.
func (a *App) followTrial() {
	key := ""
	for _, h := range a.holdings() {
		if h.TrialUntil > 0 {
			key = fmt.Sprintf("%s %d", h.Function, h.TrialUntil)
		}
	}
	a.mu.Lock()
	news := key != "" && key != a.trialShown
	a.trialShown = key
	shown := a.visible && a.view == ViewFull && a.panel == "protection"
	if news && !shown {
		a.panel = "protection"
	}
	a.mu.Unlock()
	if news && !shown {
		log.Printf("view: the confirmation of a change of protection shows")
		a.show(ViewFull)
	}
}
