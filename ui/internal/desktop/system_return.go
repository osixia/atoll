package desktop

import (
	"context"
	"log"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

// ReturnSystem, in the administrator mode, goes back to version, the one before the last update of the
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

// CancelSystemReturn, in the administrator mode, gives up a return still waiting for the restart.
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
// failed. The pages tell one the agent did not give up, the administrator
// mode closed meanwhile among others.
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

// InstallLeftSystem, in the administrator mode, prepares again the version
// left aside, by a return or its start having failed, which does not come
// back by itself.
func (p *API) InstallLeftSystem() error {
	a := p.app
	system := a.systemUpdateShown()
	if system == nil {
		return errNoSystem
	}
	version := system.Left
	if system.Failed != "" && !system.ReturnFailed {
		version = system.Failed
	}
	if version == "" {
		return errNoSystem
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
	defer cancel()
	return a.prepareOnlineSystem(ctx, version)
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
