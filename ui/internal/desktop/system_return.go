package desktop

import (
	"context"
	"log"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

// ReturnSystem goes back to version, the one before the last update of the
// system (ARCHITECTURE.md 13.3, « Régressions découvertes tard »): the agent
// decides first, nothing closing if it refuses, then the computer restarts
// as Shutdown does. Kept on, the return is given up (stayOn).
func (p *API) ReturnSystem(version string) error {
	a := p.app
	if !a.onISO() {
		return errNoSystem
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	// Set first: an answer lost may hide a return published.
	a.returning.Store(true)
	if err := a.Agent.ReturnSystem(ctx, version); err != nil {
		a.stayOn()
		return systemMessage(err, "Impossible de revenir à la version précédente.")
	}
	a.readIsletPlan(ctx)
	return p.Shutdown(true, false)
}

// CancelSystemReturn gives up a return still waiting for the restart.
func (p *API) CancelSystemReturn() error {
	if !p.app.onISO() {
		return errNoSystem
	}
	p.app.returning.Store(false)
	return p.app.withdrawReturn()
}

func (a *App) withdrawReturn() error {
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	err := a.Agent.WithdrawSystemReturn(ctx)
	a.readIsletPlan(ctx)
	return systemMessage(err, "Le retour à la version précédente n’a pas pu être annulé.")
}

// stayOn gives up the return whose restart does not go on: cancelled, or
// failed. Its page tells one the agent could not give up.
func (a *App) stayOn() {
	if !a.returning.Swap(false) {
		return
	}
	go func() {
		if err := a.withdrawReturn(); err != nil {
			log.Printf("system return: %v", err)
		}
	}()
}

// InstallLeftSystem prepares again the version a return left, which does
// not come back by itself for now.
func (p *API) InstallLeftSystem() error {
	a := p.app
	system := a.systemUpdateShown()
	if system == nil || system.Left == "" {
		return errNoSystem
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
	defer cancel()
	return a.prepareOnlineSystem(ctx, system.Left)
}

// SetSystemReturn, in the administrator mode, permits or forbids that
// return on this computer.
func (p *API) SetSystemReturn(allowed bool) error {
	if !p.app.onISO() {
		return errNoSystem
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		c.UpdateReturn = &policy.Setting[bool]{Value: allowed}
		return nil
	})
}
