package desktop

import (
	"errors"

	"github.com/osixia/atoll/ui/internal/environments"
)

// Leaving is a shutdown, a restart or an end of session under way, shown on
// the whole screen from the choice of the person to the end
// (ARCHITECTURE.md 11.1.2): the environments closing, one that does not
// close and its forcing. How is off, restart or session; Stuck tells that the shutdown stopped on
// environments that did not close, to ask again forced. An environment
// slow to close is said stuck before (environments.Status.Stuck), the
// shutdown waiting on.
type Leaving struct {
	Failure string `json:"failure,omitempty"`
	Update  string `json:"update,omitempty"`
	How     string `json:"how"`
	Stuck   bool   `json:"stuck"`
}

// startLeaving shows the screen of the shutdown on the whole screen, over
// the islets, before they close.
func (a *App) startLeaving(how, update string) {
	a.mu.Lock()
	a.leaving = &Leaving{How: how, Update: update}
	a.mu.Unlock()
	a.show(ViewFull)
	a.emit("environments:changed", nil)
}

// The window that initiated shutdown may already be hidden. Keep the
// failure on the full screen until acknowledged, without a force action.
func (a *App) shutdownFailed(message string) {
	a.mu.Lock()
	if a.leaving != nil {
		a.leaving.Failure = message
		a.leaving.Stuck = false
		a.leaving.Update = ""
	}
	a.mu.Unlock()
	a.emit("environments:changed", nil)
}

// leavingStopped follows a shutdown that did not go on: environments that
// did not close keep the screen, with the question of forcing them;
// another failure gives the screens back. Without error, it was cancelled,
// the screens given back already, or asked again, forced, its screen kept.
func (a *App) leavingStopped(err error) {
	if err == nil {
		return
	}
	a.mu.Lock()
	stuck := errors.Is(err, environments.ErrNotClosed) && a.leaving != nil
	if stuck {
		a.leaving.Stuck = true
	}
	shown := a.leaving != nil
	if !stuck {
		a.leaving = nil
	}
	a.mu.Unlock()
	if shown && !stuck {
		a.giveScreensBack()
	}
	a.emit("environments:changed", nil)
}

// stuckOnly is the error a shutdown that did not go on gives the interface:
// none when every environment that failed only did not close, the state
// telling it then (Leaving.Stuck, environments.Status.Stuck), which the
// screen of the shutdown decides on to ask to force them; err otherwise.
func stuckOnly(err error) error {
	if err != nil && notClosedOnly(err) {
		return nil
	}
	return err
}

// notClosedOnly tells whether each error joined in err is ErrNotClosed.
func notClosedOnly(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		errs := joined.Unwrap()
		for _, e := range errs {
			if !notClosedOnly(e) {
				return false
			}
		}
		return len(errs) > 0
	}
	return errors.Is(err, environments.ErrNotClosed)
}

// leavingNow is the shutdown under way, a copy, for the state.
func (a *App) leavingNow() *Leaving {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.leaving == nil {
		return nil
	}
	l := *a.leaving
	return &l
}

// giveScreensBack hides the screen of the shutdown, back to the islets,
// once the window was shown.
func (a *App) giveScreensBack() {
	a.mu.Lock()
	visible := a.visible
	a.mu.Unlock()
	if visible {
		a.hide()
	}
}
