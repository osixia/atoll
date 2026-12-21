package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/policy"
)

var errVaultRequired = errors.New("Le code de déverrouillage est imposé par l’administrateur.")

// vaultRequired refuses the removal of the vault while p requires one,
// said by whoever set it; nil otherwise.
func vaultRequired(p policy.Policy) error {
	if required, _ := p.VaultNow(); required {
		return lockedRefusal(errVaultRequired, policy.SetBy(p.Locked, "vault"), "Le code de déverrouillage est imposé")
	}
	return nil
}

type vaultRemoval struct {
	ticket, person string
	until          time.Time
}

func (v *vaults) PrepareRemoval(ctx context.Context, ticket string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	a := v.change
	if a == nil || !sameChangeTicket(a.ticket, ticket) {
		return "", errVaultChangeExpired
	}
	person := a.person
	valid := person == v.person() && v.now().Before(a.until)
	v.dropChange()
	v.removal = nil
	if !valid {
		return "", errVaultChangeExpired
	}
	if err := vaultRequired(v.policy()); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errVaultFailed
	}
	next := hex.EncodeToString(raw[:])
	// Only permission remains while copying. No vault key or code is retained.
	v.removal = &vaultRemoval{ticket: next, person: person, until: v.now().Add(6 * time.Hour)}
	return next, nil
}

func (v *vaults) Remove(ctx context.Context, ticket string) error {
	v.carrying.Lock()
	defer v.carrying.Unlock()
	v.mu.Lock()
	var resume func()
	defer func() {
		v.mu.Unlock()
		if resume != nil {
			resume()
		}
	}()
	a := v.removal
	if a == nil || !sameChangeTicket(a.ticket, ticket) {
		return errVaultChangeExpired
	}
	v.removal = nil
	if a.person != v.person() || !v.now().Before(a.until) {
		return errVaultChangeExpired
	}
	if err := vaultRequired(v.policy()); err != nil {
		return err
	}
	if v.prepareRemoval == nil {
		return errVaultAvailable
	}
	// The directories of the managed islets leave the vault before it goes.
	if v.carryIslets != nil {
		if err := v.carryIslets(ctx, a.person, "to-clear"); err != nil {
			return err
		}
	}
	release, err := v.prepareRemoval(ctx)
	if err != nil {
		return err
	}
	resume = release
	if err := vaultRequired(v.policy()); err != nil {
		return err
	}
	commit := func() error { return v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_REMOVE}) }
	if v.removeIfOptional != nil {
		err = v.removeIfOptional(a.person, commit)
	} else {
		err = commit()
	}
	// Removal might have committed even if its response was lost. Read it again.
	v.known = false
	if err != nil {
		return err
	}
	// A former key of the administrator only this vault was sealed for
	// goes (ARCHITECTURE.md 12.10).
	if v.recovery != nil {
		v.recovery.forget(ctx)
	}
	if err := v.pins.Forget(a.person); err != nil {
		return err
	}
	return v.keys.Forget(a.person)
}
