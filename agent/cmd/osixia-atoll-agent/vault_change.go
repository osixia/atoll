package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

const vaultChangeLifetime = 2 * time.Minute

var errVaultChangeExpired = errors.New("La vérification a expiré. Vérifiez de nouveau votre accès actuel.")

// One bounded authorization per account, only in the agent's memory. The
// timer clears the material even when the interface disappears entirely.
type vaultChange struct {
	ticket, person string
	given, current []byte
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
	if v.removal != nil && sameChangeTicket(v.removal.ticket, ticket) {
		v.removal = nil
	}
	if v.change != nil && sameChangeTicket(v.change.ticket, ticket) {
		v.dropChange()
	}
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
	v.removal = nil
	v.restore()
	if v.waitUntil.After(v.now()) {
		return "", errVaultWait
	}
	person := v.person()
	hasPIN, hasKey := v.pins.Has(person), v.keys.Has(person)
	// Counted before the check, settled by its outcome (attempt); a code
	// no vault could have is a wrong one, counted as such.
	try := v.attempt()
	if current == "" || !utf8.ValidString(current) || len(current) > maxSecret {
		v.settle(try, errVaultWrong)
		return "", errVaultWrong
	}
	given, err := v.currentSecret(ctx, person, current, hasPIN, hasKey)
	if err == nil {
		err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_VERIFY, Secret: given})
	}
	v.settle(try, err)
	if err != nil {
		clear(given)
		return "", err
	}
	if err := request.Err(); err != nil {
		clear(given)
		return "", err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		clear(given)
		return "", errVaultFailed
	}
	a := &vaultChange{ticket: hex.EncodeToString(raw[:]), person: person, given: given,
		hasPIN: hasPIN, hasKey: hasKey, until: v.now().Add(vaultChangeLifetime)}
	// Only PIN/key changes need the old code; long codes already are given.
	if hasPIN || hasKey {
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
		return err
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
	if a.hasKey && mode == modeKey {
		// Recheck the plugged key's identity: it may have been swapped while
		// the new code was being typed. A code shared by two keys is not identity.
		try := v.attempt()
		err := v.changeKeyPIN(ctx, a.person, string(a.current), secret)
		v.settle(try, err)
		return err
	}
	if a.hasPIN && mode == modePIN {
		try := v.attempt()
		err := v.changePIN(ctx, a.person, string(a.current), secret)
		v.settle(try, err)
		return err
	}
	next, finish, err := v.newSecret(ctx, secret, mode)
	if err != nil {
		return err
	}
	err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: a.given, NewSecret: next})
	finish(err)
	return err
}
