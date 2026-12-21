package main

import (
	"context"
	"errors"
	"log"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// changePIN replaces the PIN current of person by next (ARCHITECTURE.md
// 6.0.1 and 6.3): a new key of the vault, drawn and sealed under next, put
// in the vault in place of the key current unseals, never the same key
// sealed again, which a former copy of the file opens with current. The
// vault keeps the former key or the new one, never none (the spare slot,
// internal/vault); the file keeps both while the change goes, the former
// one alone if the vault refused the new one, the new one alone once the
// vault took it. The vault open; with v.mu held, the try counted by the
// caller.
func (v *vaults) changePIN(ctx context.Context, person, current, next string) error {
	keys, err := v.pins.Keys(person, current)
	v.tpmWaiting = errors.Is(err, errVaultTPMWait)
	if err != nil {
		return err
	}
	defer func() {
		for _, k := range keys {
			clear(k.secret)
		}
	}()
	// The key the vault takes: hers, or that of a change interrupted,
	// then kept alone, so that the new key goes in place of the one that
	// opens and an interruption leaves one of the two.
	var given *pinKey
	for i := range keys {
		err := v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_VERIFY, Secret: keys[i].secret})
		if err == nil {
			given = &keys[i]
			break
		}
		if !errors.Is(err, errVaultWrong) {
			return err
		}
	}
	if given == nil {
		return v.unsealedOpenNothing(person, len(keys))
	}
	if err := v.pins.Keep(person, given.pending); err != nil {
		log.Printf("vault PIN: %v", err)
		return errVaultFailed
	}
	key, err := v.pins.Prepare(person, next)
	if err != nil {
		log.Printf("vault PIN: not sealed: %v", err)
		return errVaultFailed
	}
	defer clear(key)
	err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: given.secret, NewSecret: key})
	switch {
	case err == nil:
		// Not written: the vault already has the new key alone, the next
		// opening by next makes it hers (openByPIN).
		if err := v.pins.Commit(person); err != nil {
			log.Printf("vault PIN: %v", err)
		}
	case errors.Is(err, errVaultWrong), errors.Is(err, errVaultBusy), errors.Is(err, errVaultMissing):
		// Refused before anything changed: the new key opens nothing.
		v.pins.Drop(person)
	default:
		// Not known whether the vault took the new key: both kept, the
		// next opening keeps the one that opens.
		log.Printf("vault PIN: change of %s not confirmed, both keys kept: %v", person, err)
	}
	return err
}

// unsealedOpenNothing is the error when the n keys the PIN of person
// unsealed open nothing: a wrong PIN when another key of hers refused it,
// the key of a change her vault did not take, or the one it replaced;
// otherwise the keys kept are not those of her vault.
func (v *vaults) unsealedOpenNothing(person string, n int) error {
	if v.pins.Sealed(person) > n {
		return errVaultWrong
	}
	log.Printf("vault PIN: the keys of %s unsealed open nothing", person)
	return errVaultTPM
}
