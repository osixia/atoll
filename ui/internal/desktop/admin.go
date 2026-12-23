package desktop

import (
	"context"
	"errors"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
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

// AdminKeyAnswer is what a gesture of the administrator code answers when
// the computer requires their security key too: KeyNeeded, the code was
// right, the key is asked, Error saying what failed of it.
type AdminKeyAnswer struct {
	KeyNeeded bool   `json:"keyNeeded"`
	Error     string `json:"error"`
}

// adminKeyCall is adminCall for such a gesture, the touch of the key waited
// for: call gives whether the key is needed, with its error, which is none
// while keyCode, the code of the key, was not asked yet.
func (p *API) adminKeyCall(keyCode string, call func(context.Context) (bool, error)) (AdminKeyAnswer, error) {
	var needed bool
	err := p.adminCallFor(agentipc.SlowRequestTime, func(ctx context.Context) (err error) {
		needed, err = call(ctx)
		return err
	})
	return adminKeyAnswer(keyCode, needed, err)
}

func adminKeyAnswer(keyCode string, needed bool, err error) (AdminKeyAnswer, error) {
	if !needed || err == nil {
		return AdminKeyAnswer{}, err
	}
	answer := AdminKeyAnswer{KeyNeeded: true}
	if keyCode != "" {
		answer.Error = err.Error()
	}
	return answer, nil
}

// AdminUnlock opens the administrator mode with code, and keyCode, the code
// of the security key of the administrator, once the answer asks it.
func (p *API) AdminUnlock(code, keyCode string) (AdminKeyAnswer, error) {
	return p.adminKeyCall(keyCode, func(ctx context.Context) (bool, error) { return p.app.Agent.AdminUnlock(ctx, code, keyCode) })
}

// AddAdminKey registers the security key plugged in for the administrator,
// under its code keyCode, in the administrator mode; or by code, while the
// computer requires a key and none is registered, asked alone first.
func (p *API) AddAdminKey(code, keyCode string) (AdminKeyAnswer, error) {
	return p.adminKeyCall(keyCode, func(ctx context.Context) (bool, error) { return p.app.Agent.AddAdminKey(ctx, code, keyCode) })
}

// RemoveAdminKey forgets the security key id of the administrator, in the
// administrator mode.
func (p *API) RemoveAdminKey(id string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.RemoveAdminKey(ctx, id) })
}

// CancelAdminKey gives up the gesture that waits for the security key of
// the administrator.
func (p *API) CancelAdminKey() error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.CancelAdminKey(ctx) })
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
	p.app.adminShown.Store(on)
	p.app.publishAll()
	return nil
}

// adminShownNow tells whether the administrator mode without code is open:
// a code set since closes it, the mode then being osixia-atoll-agent's; so
// does a code the organisation requires, none chosen yet (CodeRequired).
func (a *App) adminShownNow() bool {
	s := a.admin()
	return a.adminShown.Load() && !s.Protected && !s.CodeRequired
}
