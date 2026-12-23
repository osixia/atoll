package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The key of the administrator before the opening of a vault
// (ARCHITECTURE.md 12.10, « Clé de l’administrateur à l’écran de
// démarrage »): the recovery of a vault, the end of the wait of the TPM and
// letting a person in ask it at the start, once the administrator code is
// right. The wait only says where that step is: it lets nothing through,
// and the action is asked again with the code, not kept here, and that of
// the key, both checked as ever.

// adminKeyWait bounds the step, from the last right administrator code, the
// start screen then forgetting the code typed: longer than the action
// itself (agentipc.SlowRequestTime).
const adminKeyWait = 3 * time.Minute

var errPersonKeyWait = errors.New("La clé de sécurité de la personne n’a pas été branchée à temps : recommencez.")

// adminKeyStart is that wait; nil waits for nothing.
type adminKeyStart struct {
	// closed tells whether no space is open; changed that the state did.
	closed  func() bool
	changed func()
	// holder tells who holds the USB, usb the USB VM of now; nil until
	// reach.
	holder func() holders.Holder
	usb    func() *usbvm.Manager

	mu    sync.Mutex
	timer *time.Timer
	// round is that of the wait, 0 without; rounds counts them, each right
	// administrator code beginning one. ok: the key of this round proved.
	round, rounds uint64
	ok            bool
	// person: the key of the person waited for in place of the other.
	person bool
	// cancel ends the proof under way.
	cancel context.CancelFunc
}

func newAdminKeyStart(closed func() bool, changed func()) *adminKeyStart {
	return &adminKeyStart{closed: closed, changed: changed}
}

// reach gives it the USB, once known.
func (k *adminKeyStart) reach(holder func() holders.Holder, usb func() *usbvm.Manager) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.holder, k.usb = holder, usb
}

// ask begins the wait, or begins it again, the administrator code just
// checked: nothing once a space is open, the interface asking there.
func (k *adminKeyStart) ask() {
	if k == nil || !k.closed() {
		return
	}
	k.mu.Lock()
	k.rounds++
	round := k.rounds
	k.round, k.ok, k.person = round, false, false
	if k.timer != nil {
		k.timer.Stop()
	}
	k.timer = time.AfterFunc(adminKeyWait, func() { k.drop(round) })
	k.mu.Unlock()
	k.changed()
}

// drop ends the wait of round, any for 0, and the proof under way.
func (k *adminKeyStart) drop(round uint64) {
	if k == nil {
		return
	}
	k.mu.Lock()
	if k.round == 0 || round != 0 && k.round != round {
		k.mu.Unlock()
		return
	}
	k.round, k.person = 0, false
	k.timer.Stop()
	if k.cancel != nil {
		k.cancel()
	}
	k.mu.Unlock()
	k.changed()
}

// waiting tells whether a key of the administrator is waited for.
func (k *adminKeyStart) waiting() bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.round != 0
}

// during is ctx for a proof, ended with the wait, at once when it was given
// up since it was asked; the function ends it.
func (k *adminKeyStart) during(ctx context.Context) (context.Context, func()) {
	if k == nil {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.round != 0 {
		k.cancel = cancel
	} else if k.closed() {
		cancel()
	}
	return ctx, func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.cancel = nil
		cancel()
	}
}

// proved says the key of this round served.
func (k *adminKeyStart) proved() {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.ok = true
}

// forPerson says whether the key of the person is waited for now.
func (k *adminKeyStart) forPerson(on bool) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.person = on && k.round != 0
	k.mu.Unlock()
	k.changed()
}

// state is the wait as the responses tell it.
func (k *adminKeyStart) state() agentv1.AdminKeyWait {
	k.mu.Lock()
	round, person, holder, usb := k.round, k.person, k.holder, k.usb
	k.mu.Unlock()
	switch {
	case round == 0:
		return agentv1.AdminKeyWait_ADMIN_KEY_WAIT_UNSPECIFIED
	case person:
		return agentv1.AdminKeyWait_ADMIN_KEY_WAIT_PERSON
	case holder() == holders.Computer:
		return agentv1.AdminKeyWait_ADMIN_KEY_WAIT_READY
	}
	vm := usb()
	if vm == nil {
		return agentv1.AdminKeyWait_ADMIN_KEY_WAIT_FAILED
	}
	switch vm.DiagnosticState() {
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY:
		return agentv1.AdminKeyWait_ADMIN_KEY_WAIT_READY
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE:
		return agentv1.AdminKeyWait_ADMIN_KEY_WAIT_FAILED
	}
	return agentv1.AdminKeyWait_ADMIN_KEY_WAIT_STARTING
}

// adminKeyActions are the actions of the start that end the wait unless
// they ask the key and it is still to prove: those of the administrator
// code, and those by which the person goes on without it; another person
// chosen ends it too (main).
var adminKeyActions = map[agentv1.Action]bool{
	agentv1.Action_ACTION_RECOVER_VAULT:       true,
	agentv1.Action_ACTION_RESET_TPM_LOCKOUT:   true,
	agentv1.Action_ACTION_ADMIT:               true,
	agentv1.Action_ACTION_ADMIN_UNLOCK:        true,
	agentv1.Action_ACTION_OPEN_VAULT:          true,
	agentv1.Action_ACTION_CREATE_VAULT:        true,
	agentv1.Action_ACTION_VAULT_RECOVERY_CODE: true,
}

// withAdminKeyStart gives the wait in every response, ends it with its
// action, and gives it up when asked (ACTION_CANCEL_ADMIN_KEY).
func withAdminKeyStart(call func(context.Context, *agentv1.Request) *agentv1.Response, k *adminKeyStart) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var response *agentv1.Response
		if r.Action == agentv1.Action_ACTION_CANCEL_ADMIN_KEY {
			k.drop(0)
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		} else {
			k.mu.Lock()
			before := k.rounds
			k.mu.Unlock()
			response = call(ctx, r)
			if adminKeyActions[r.Action] {
				k.mu.Lock()
				still := k.rounds != before && !k.ok
				k.mu.Unlock()
				if !still {
					k.drop(0)
				}
			}
		}
		if wait := k.state(); wait != agentv1.AdminKeyWait_ADMIN_KEY_WAIT_UNSPECIFIED {
			if response.Admin == nil {
				response.Admin = &agentv1.AdminState{}
			}
			response.Admin.KeyWait = wait
		}
		return response
	}
}

// personKeyWait bounds waitPersonKey, within the time of the recovery, of
// which personKeyLeft is kept for what follows.
const (
	personKeyWait = 45 * time.Second
	personKeyLeft = 50 * time.Second
)

// waitPersonKey waits for the key of the administrator to be unplugged,
// then another to be plugged in: that of the person, which will protect the
// vault recovered. With v.mu held.
func (v *vaults) waitPersonKey(ctx context.Context) error {
	if v.keyPresence == nil {
		return errKeyNotOffered
	}
	end := time.Now().Add(personKeyWait)
	if limit, ok := ctx.Deadline(); ok && limit.Add(-personKeyLeft).Before(end) {
		end = limit.Add(-personKeyLeft)
	}
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	ctx, done := v.keyStart.during(ctx)
	defer done()
	v.keyStart.forPerson(true)
	defer v.keyStart.forPerson(false)
	ctx, stop := v.keyGestures.during(ctx)
	defer stop()
	v.keyGestures.forPerson(true)
	defer v.keyGestures.forPerson(false)
	for gone := false; ; {
		ids, changed := v.keyPresence()
		if len(ids) == 0 {
			gone = true
		} else if gone && len(ids) == 1 {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return errPersonKeyWait
		}
	}
}
