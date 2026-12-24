package desktop

import (
	"context"
	"errors"
	"time"

	"github.com/osixia/atoll/ui/internal/agentclient"
)

// The administrator mode (ARCHITECTURE.md 12.10) is osixia-atoll-agent's: the
// interface only shows it and passes the code once, never keeping it.

func (a *App) admin() agentclient.Admin {
	if a.Agent == nil {
		return agentclient.Admin{}
	}
	return a.Agent.Admin()
}

func (p *API) adminCall(call func(context.Context) error) error {
	return p.adminCallFor(20*time.Second, call)
}

func (p *API) adminCallFor(most time.Duration, call func(context.Context) error) error {
	if p.app.Agent == nil {
		return errors.New("Le mode administrateur n’est pas disponible en démo.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), most)
	defer cancel()
	err := call(ctx)
	p.app.publishAll()
	return err
}

// AdminUnlock opens the administrator mode with code.
func (p *API) AdminUnlock(code string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.AdminUnlock(ctx, code) })
}

// AdminLock ends the administrator mode.
func (p *API) AdminLock() error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.AdminLock(ctx) })
}

// SetAdminCode chooses, changes, current given, or, empty, removes the
// administrator code,
// while the mode is open.
func (p *API) SetAdminCode(current, code string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.SetAdminCode(ctx, current, code) })
}

// adminUntil is the end of the administrator mode for the badge of the
// bars, while open under a code; without code, the badge shows without
// minutes (adminShownNow).
func adminUntil(s agentclient.Admin) int64 {
	if s.Protected && s.Open {
		return s.Until
	}
	return 0
}

// ShowAdmin opens, or quits, the administrator mode of a computer without
// code: nothing to unlock, the person being its administrator, it only
// shows in the pages the rules of the computer, which anyone using it may
// change (admin-rules.tsx). Held by the interface, for all its windows,
// until quitted or the interface restarts; osixia-atoll-agent decides as before.
func (p *API) ShowAdmin(on bool) error {
	if on && p.app.admin().Protected {
		return errors.New("Le mode administrateur s’ouvre avec son code sur cet ordinateur.")
	}
	if on && p.app.admin().Closed {
		return errors.New("L’administration de cet ordinateur est fermée par votre organisation.")
	}
	if on && p.app.admin().Awaiting {
		return errors.New("L’administration de cet ordinateur s’ouvrira quand votre organisation aura reçu son code administrateur.")
	}
	p.app.adminShown.Store(on)
	p.app.publishAll()
	return nil
}

// adminShownNow tells whether the administrator mode without code is open:
// a code set since closes it, the mode then being osixia-atoll-agent's; so
// does a code the organisation requires, none chosen yet (CodeRequired), no
// administration allowed here (Closed), or not yet (Awaiting).
func (a *App) adminShownNow() bool {
	s := a.admin()
	return a.adminShown.Load() && !s.Protected && !s.CodeRequired && !s.Closed && !s.Awaiting
}
