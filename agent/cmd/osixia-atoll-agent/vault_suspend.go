package main

import (
	"context"
	"errors"
	"log"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// The key of the vault wiped from the memory while the computer is locked
// (ARCHITECTURE.md 11.1.3, « Clé du coffre effacée de la mémoire »): once the
// space of the person is set aside, osixia-atoll-agent has the vault service
// suspend it (OPERATION_SUSPEND); the code of unlocking, or the recovery
// while locked, gives the key back (OPERATION_RESUME) before anything else.
//
// A development option, off by default (--vault-suspend), until it is tried
// on the computer: off, the vault stays open while locked, as before, and
// nothing of this path runs. A vault the service says suspended is resumed
// whatever the option, a start of osixia-atoll-agent with the option changed
// included: never let go of the lock without its key back.

var errVaultResume = errors.New("Votre espace n’a pas pu être rouvert. Réessayez dans un instant.")

// suspendedWait bounds how long the turning off waits for an operation on
// the vault, a suspension under way, before reading whether it is
// suspended; moved by tests.
var suspendedWait = 30 * time.Second

// Suspend has the open vault of the person suspended, the space set aside
// for the lock (stationPreparation). Without the option, without vault, or
// suspended already, nothing.
func (v *vaults) Suspend(ctx context.Context) error {
	if !v.suspendOn {
		return nil
	}
	if err := v.mu.lockWithin(ctx); err != nil {
		return err
	}
	defer v.mu.Unlock()
	v.refresh(ctx)
	if !v.available || v.state == nil || !v.state.Exists || !v.state.Open || v.state.Suspended {
		return nil
	}
	if err := v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_SUSPEND}); err != nil {
		return err
	}
	log.Printf("vault: key out of the memory until the unlock")
	return nil
}

// resumes tells whether the unlock and the recovery while locked give the
// key back (RESUME) rather than only check it (VERIFY): with the option, or
// the vault suspended. With v.mu held.
func (v *vaults) resumes() bool {
	return v.suspendOn || v.state != nil && v.state.Suspended
}

// resumeBy gives the key back to the vault by key, that of the secret, or
// of the recovery when recovery: a wrong one is errVaultWrong, for the
// caller to count, and gives nothing back. wasSuspended tells whether the
// vault was suspended before, for suspendAgain. With v.mu held.
func (v *vaults) resumeBy(ctx context.Context, key []byte, recovery bool) (wasSuspended bool, err error) {
	wasSuspended = v.state != nil && v.state.Suspended
	r := &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RESUME}
	if recovery {
		r.Recovery = key
	} else {
		r.Secret = key
	}
	err = v.send(ctx, r)
	switch {
	case errors.Is(err, errVaultUnanswered):
		err = unanswered{errVaultResume}
	case errors.Is(err, errVaultFailed):
		err = errVaultResume
	}
	if err == nil && wasSuspended {
		log.Printf("vault: key given back")
	}
	return wasSuspended, err
}

// suspendAgain suspends again the vault resumed for a recovery while
// locked that did not end the lock: the space is still set aside, and the
// work lock still held by osixia-atoll-agent, the computer locked. With v.mu held.
func (v *vaults) suspendAgain(ctx context.Context) {
	if err := v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_SUSPEND}); err != nil {
		log.Printf("vault: not suspended again after a recovery that failed: %v", err)
	}
}

// keyCleared tells, for the state of the lock, whether the key of the vault
// is out of the memory, as the service last told; never waits.
func (v *vaults) keyCleared() bool { return v.suspended.Load() }

// suspendedNow tells whether the vault is suspended once the operation
// under way on it, a suspension included, has ended: suspendedWait at most,
// then as last told. Without the option and not told suspended, no at
// once, nothing asked.
func (v *vaults) suspendedNow(ctx context.Context) bool {
	if !v.suspendOn && !v.suspended.Load() {
		return false
	}
	wait, cancel := context.WithTimeout(ctx, suspendedWait)
	defer cancel()
	if err := v.mu.lockWithin(wait); err != nil {
		return v.suspended.Load()
	}
	defer v.mu.Unlock()
	v.refresh(ctx)
	return v.suspended.Load()
}

// keep takes the state the service answers. A vault found suspended, the
// lock of the computer lost (osixia-atoll-agent started again meanwhile), locks it:
// only its code gives the key back. With v.mu held.
func (v *vaults) keep(response *vaultv1.Response) {
	v.state = response
	v.open.Store(response.Exists && response.Open)
	v.suspended.Store(response.Suspended)
	v.follow(response)
	if response.Suspended && v.foundSuspended != nil {
		// Apart: what follows the lock reads the vault.
		go v.foundSuspended()
	}
}
