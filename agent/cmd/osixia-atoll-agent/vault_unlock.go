package main

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"
)

// unlockWait is how long the unlock waits for an operation on the vault;
// moved by tests.
var unlockWait = 5 * time.Second

var errVaultOccupied = errors.New("Votre espace termine une opération. Réessayez dans un instant.")

// errVaultUnreached refuses the unlock while the service of the vaults does
// not answer: not knowing whether the person has a vault is never taken for
// having none, which would unlock without code.
var errVaultUnreached = errors.New("Votre espace ne répond pas. Réessayez dans un instant.")

// CheckUnlock checks the code of unlocking of the person on her open
// vault, as at the opening: counted and slowed down (ARCHITECTURE.md
// 11.1.3, « Un seul code, celui du démarrage »), that of her security key
// when it opens by it. A missing or unreachable vault never unlocks the session.
//
// A long operation on the vault holding it, the unlock does not wait for it
// past unlockWait: the person tries again, the try not counted.
//
// The vault suspended at the lock, or with the option that suspends it, the
// check is the resumption itself (RESUME), before anything else of the
// unlock: a wrong code is counted and gives nothing back, a resumption that
// fails otherwise leaves the computer locked and says so.
func (v *vaults) CheckUnlock(ctx context.Context, code string) error {
	wait, cancel := context.WithTimeout(ctx, unlockWait)
	err := v.mu.lockWithin(wait)
	cancel()
	if err != nil {
		return errVaultOccupied
	}
	defer v.mu.Unlock()
	ctx, stop := checking(ctx)
	defer stop()
	v.refresh(ctx)
	if v.state == nil {
		return errVaultUnreached
	}
	if !v.state.Exists {
		return errVaultLocked
	}
	v.restore()
	if v.waitLeft() > 0 {
		return v.waiting(useUnlock)
	}
	// Counted before the check, settled by its outcome (attempt).
	try := v.attempt(useUnlock)
	if code == "" || !utf8.ValidString(code) || len(code) > maxSecret {
		v.settle(try, errVaultWrong)
		return errVaultWrong
	}
	use := v.verifying(ctx)
	if v.resumes() {
		use = func(s []byte) error {
			_, err := v.resumeBy(ctx, s, false)
			return err
		}
	}
	// A change still pending ends at the next opening (Open).
	given, _, err := v.tryCode(ctx, try, code, use)
	clear(given)
	v.settle(try, err)
	return err
}
