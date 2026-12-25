package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/agentipc"
)

const vaultChangeLifetime = 2 * time.Minute

var errVaultChangeExpired = errors.New("La vérification a expiré. Vérifiez de nouveau votre accès actuel.")

// One bounded authorization per account, only in the agent's memory. The
// timer clears the material even when the interface disappears entirely.
type vaultChange struct {
	ticket, person string
	given, current []byte
	form           codeForm
	hasPIN, hasKey bool
	until          time.Time
	timer          *time.Timer
}

// With v.mu held.
func (v *vaults) dropChange() {
	if a := v.change; a != nil {
		a.timer.Stop()
		clear(a.given)
		clear(a.current)
		v.change = nil
	}
}

func (v *vaults) CancelChange(ticket string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.change != nil && sameChangeTicket(v.change.ticket, ticket) {
		v.dropChange()
	}
}

// ForgetChange drops the change authorized and not finished: the computer
// locks, and what opens the vault must not stay in the memory, nor finish a
// change afterwards (ARCHITECTURE.md 11.1.3).
func (v *vaults) ForgetChange(ctx context.Context) error {
	if err := v.mu.lockWithin(ctx); err != nil {
		return err
	}
	defer v.mu.Unlock()
	v.dropChange()
	return nil
}

func sameChangeTicket(a, b string) bool {
	return len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (v *vaults) AuthorizeChange(ctx context.Context, current string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	// The check runs to its end, the client gone or not; the ticket is
	// still refused below once the request is cancelled.
	request := ctx
	ctx, cancel := checking(ctx)
	defer cancel()
	v.dropChange()
	v.restore()
	if v.waitLeft() > 0 {
		return "", v.waiting(useChange)
	}
	person := v.person()
	hasPIN, hasKey := v.pins.Has(person), v.keys.Has(person)
	// Counted before the check, settled by its outcome (attempt); a code
	// no vault could have is a wrong one, counted as such.
	try := v.attempt(useChange)
	if current == "" || !utf8.ValidString(current) || len(current) > maxSecret {
		v.settle(try, errVaultWrong)
		return "", errVaultWrong
	}
	given, form, err := v.tryCode(ctx, try, current, v.verifying(ctx))
	v.settle(try, err)
	if err != nil {
		clear(given)
		return "", err
	}
	if err := request.Err(); err != nil {
		clear(given)
		return "", agentipc.Shown(errVaultChangeExpired.Error(), err)
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		clear(given)
		return "", errVaultFailed
	}
	a := &vaultChange{ticket: hex.EncodeToString(raw[:]), person: person, given: given, form: form,
		hasPIN: hasPIN, hasKey: hasKey, until: v.now().Add(vaultChangeLifetime)}
	// Only the change of the code of the key needs the old one.
	if form.mode == modeKey {
		a.current = []byte(current)
	}
	a.timer = time.AfterFunc(vaultChangeLifetime, func() {
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.change == a {
			v.dropChange()
		}
	})
	v.change = a
	return a.ticket, nil
}

func (v *vaults) FinishChange(ctx context.Context, ticket, secret string, useKey bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	a := v.change
	if a == nil || !sameChangeTicket(a.ticket, ticket) {
		return errVaultChangeExpired
	}
	// Consume before any work, including errors. No replay or concurrent use.
	v.change = nil
	a.timer.Stop()
	defer clear(a.given)
	defer clear(a.current)
	if a.person != v.person() || !v.now().Before(a.until) || a.hasPIN != v.pins.Has(a.person) || a.hasKey != v.keys.Has(a.person) {
		return errVaultChangeExpired
	}
	if err := ctx.Err(); err != nil {
		return agentipc.Shown(errVaultChangeExpired.Error(), err)
	}
	mode, err := v.newMode(useKey, a.hasPIN || v.pins.Available())
	if err != nil {
		return err
	}
	if err := v.checkNew(secret, mode); err != nil {
		return err
	}
	// Read the service again: the vault must still be open.
	v.known = false
	v.refresh(ctx)
	if !v.available {
		return errVaultAvailable
	}
	if v.state == nil || !v.state.Open {
		return errVaultLocked
	}
	if a.form.mode == modeKey && mode == modeKey {
		// Recheck the plugged key's identity: it may have been swapped while
		// the new code was being typed. A code shared by two keys is not identity.
		try := v.attempt(useChange)
		err := v.changeCode(ctx, a.person, a.given, a.form, string(a.current), secret, mode)
		v.settle(try, err)
		return err
	}
	return v.changeCode(ctx, a.person, a.given, a.form, "", secret, mode)
}
