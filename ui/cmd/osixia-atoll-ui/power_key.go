package main

import (
	"errors"
	"log"
	"sync"
	"time"

	"github.com/osixia/atoll/ui/internal/station"
)

// The power key outside the session (ARCHITECTURE.md 11.1.2, « Bouton
// d’alimentation »): the start window, its first start and its enrollment
// by a key, and the window of the installation, hold the key in place of
// logind (station.HoldPowerKey), so that a short press never turns the
// computer off at once. labwc tells the window by the socket of its bars
// (startScreensOf.start); the window asks « Éteindre ? » and, without an
// answer, turns the computer off at the end of powerKeyWait, the time kept
// here, not by the page: a page that no longer answers still turns it off.
// Turning off goes where the window turns off already: logind for the
// start window, osixia-atoll-install for that of the installation. The
// window gone, crashed or killed, its hold ends with it and logind turns
// the computer off at the key again.

// powerKeyWait is the countdown of the question, the same as in the
// session.
const powerKeyWait = 60 * time.Second

// holdPowerKey takes the key from logind for the life of the process,
// under labwc only: without it, nothing would tell the window.
func holdPowerKey(labwcConfig string) {
	if labwcConfig == "" {
		return
	}
	if _, err := station.HoldPowerKey(); err != nil {
		log.Printf("power key: %v", err)
	}
}

// PowerKeyState is what the page shows (power-key-dialog.tsx).
type PowerKeyState struct {
	// OffAt is when the computer turns off without an answer, Unix
	// milliseconds; 0 without a question.
	OffAt int64 `json:"offAt"`
	// Off: turning off, by « Éteindre » or the end of the countdown.
	Off bool `json:"off"`
}

type stopper interface{ Stop() bool }

// powerQuestion is the question of the power key, its countdown and its
// answer.
type powerQuestion struct {
	now   func() time.Time
	after func(time.Duration, func()) stopper
	// allowed tells whether the key asks now; nil, always.
	allowed func() bool
	// turnOff turns the computer off.
	turnOff func() error
	emit    func(PowerKeyState)

	mu    sync.Mutex
	state PowerKeyState
	timer stopper
	// revision makes the timer of a question ended do nothing.
	revision uint64
}

func newPowerQuestion(turnOff func() error, emit func(PowerKeyState)) *powerQuestion {
	return &powerQuestion{now: time.Now, after: func(d time.Duration, f func()) stopper { return time.AfterFunc(d, f) },
		turnOff: turnOff, emit: emit}
}

// Ask is a press of the key: the question, its countdown started; asked
// already, shown again, its countdown going on.
func (q *powerQuestion) Ask() {
	if q == nil {
		return
	}
	if q.allowed != nil && !q.allowed() {
		log.Print("power key: not now")
		return
	}
	q.mu.Lock()
	if !q.state.Off && q.state.OffAt == 0 {
		q.revision++
		revision := q.revision
		q.state.OffAt = q.now().Add(powerKeyWait).UnixMilli()
		q.timer = q.after(powerKeyWait, func() { _ = q.off(revision) })
		log.Printf("power key: turning off in %v without an answer", powerKeyWait)
	}
	state := q.state
	q.mu.Unlock()
	q.emit(state)
}

// Cancel is « Annuler », or the question closed: the computer stays on.
func (q *powerQuestion) Cancel() {
	if q == nil {
		return
	}
	q.mu.Lock()
	if q.state.Off || q.state.OffAt == 0 {
		q.mu.Unlock()
		return
	}
	q.stop()
	q.state = PowerKeyState{}
	q.mu.Unlock()
	log.Print("power key: cancelled")
	q.emit(PowerKeyState{})
}

// Confirm is « Éteindre »: at once, the question asked.
func (q *powerQuestion) Confirm() error {
	if q == nil {
		return errNoQuestion
	}
	return q.off(0)
}

var errNoQuestion = errors.New("Aucune question en cours.")

// off turns the computer off: revision 0 by « Éteindre », else at the end
// of the countdown of that question. Turning off refused, the question
// ends and the computer stays on.
func (q *powerQuestion) off(revision uint64) error {
	q.mu.Lock()
	if q.state.Off || q.state.OffAt == 0 || revision != 0 && revision != q.revision {
		q.mu.Unlock()
		if revision == 0 {
			return errNoQuestion
		}
		return nil
	}
	q.stop()
	q.state = PowerKeyState{Off: true}
	q.mu.Unlock()
	q.emit(PowerKeyState{Off: true})
	if revision != 0 {
		log.Print("power key: no answer, turning off")
	} else {
		log.Print("power key: turning off")
	}
	err := q.turnOff()
	if err != nil {
		log.Printf("power key: %v", err)
		q.mu.Lock()
		q.state = PowerKeyState{}
		q.mu.Unlock()
		q.emit(PowerKeyState{})
	}
	return err
}

// stop ends the countdown. The caller holds q.mu.
func (q *powerQuestion) stop() {
	q.revision++
	if q.timer != nil {
		q.timer.Stop()
		q.timer = nil
	}
}

// State is the question as it is.
func (q *powerQuestion) State() PowerKeyState {
	if q == nil {
		return PowerKeyState{}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.state
}

// PowerKey, CancelPowerKey and ConfirmPowerKey are what the page of the
// start window, or of the installation, calls of the question.
func (v *VaultAPI) PowerKey() PowerKeyState { return v.power.State() }
func (v *VaultAPI) CancelPowerKey()         { v.power.Cancel() }
func (v *VaultAPI) ConfirmPowerKey() error  { return v.power.Confirm() }

// notMoving tells whether the start window may turn the computer off: not
// while the space moves into the vault, as its « Éteindre » (Shutdown).
func (v *VaultAPI) notMoving() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return !v.view.Moving
}

// turnOffByKey turns the computer off from the start window, by logind as
// its « Éteindre », nothing of the person being open yet.
func (v *VaultAPI) turnOffByKey() error {
	if !v.notMoving() {
		return errors.New("Vos données sont en cours de reprise. Attendez la fin avant d’éteindre.")
	}
	return station.Host{}.Shutdown(false)
}

// turnOffByKey asks osixia-atoll-install to turn the computer off, which
// it does at any step, the installation then to do again; without an
// answer from it, logind does.
func (a *InstallAPI) turnOffByKey() error {
	if err := a.PowerOff(); err != nil {
		log.Printf("power key: installation: %v", err)
		return station.Host{}.Shutdown(false)
	}
	return nil
}
