package main

import (
	"crypto/sha256"
	"errors"
	"log"
	"os"

	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// The authorization of the lockout of the TPM (ARCHITECTURE.md 12.10): on
// our ISO without a MDM, drawn from the administrator code, set with it,
// changed with it and emptied when it goes; it protects the limit of the
// tries that makes a PIN safe (vault_pin.go). Without an administrator code
// the TPM is left as it is, and in a session added to a Linux its TPM is
// not ours: no authorization, no PIN.

// lockoutTPM is the TPM.
type lockoutTPM interface {
	Lockout() (tpmseal.Lockout, error)
	ChangeLockout(old, auth []byte) error
	LockoutParameters(auth []byte, maxTries, interval, recovery uint32) error
	LockoutReset(auth []byte) error
}

// The limit set with the authorization: lockoutMaxTries wrong values
// before the TPM waits, then one more each lockoutInterval seconds; a
// wrong administrator code at its end waits lockoutRecovery seconds.
const (
	lockoutMaxTries = 10
	lockoutInterval = 600
	lockoutRecovery = 3600
)

type tpmLockout struct {
	tpm lockoutTPM
	// changed is told once the authorization changed: the vaults ask the
	// TPM again whether a new code is a PIN.
	changed func()
}

var (
	errLockoutWrong = errors.New("Ce n’est pas le code de l’administrateur. Cet ordinateur attend une heure avant d’en essayer un autre.")
	errLockoutWait  = errors.New("Cet ordinateur attend encore avant d’essayer un autre code de l’administrateur. Réessayez dans une heure.")
	errLockoutNone  = errors.New("Cet ordinateur n’a rien à débloquer.")
)

var errLockoutFailed = errors.New("Le code administrateur n’a pas pu être changé sur cet ordinateur. Réessayez dans une heure ; si cela continue, contactez l’assistance.")

// newTPMLockout is that of the TPM of the computer on our ISO, nil
// elsewhere.
func newTPMLockout(iso bool, changed func()) *tpmLockout {
	const path = "/dev/tpmrm0"
	if !iso {
		return nil
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return &tpmLockout{tpm: tpmseal.TPM{Path: path}, changed: changed}
}

// lockoutAuth is the authorization drawn from the administrator code: a
// digest of its own, never that which seals its key of recovery; the empty
// code gives the empty authorization.
func lockoutAuth(code string) []byte {
	if code == "" {
		return nil
	}
	sum := sha256.Sum256([]byte("osixia-atoll lockout\x00" + code))
	return sum[:]
}

// held tells whether the authorization is set, so drawn from the
// administrator code of now: on our ISO nothing else sets it.
func (l *tpmLockout) held() bool {
	if l == nil {
		return false
	}
	state, err := l.tpm.Lockout()
	if err != nil {
		log.Printf("TPM lockout: %v", err)
		return false
	}
	return state.Protected
}

// waiting tells whether the TPM waits after too many wrong values.
func (l *tpmLockout) waiting() bool {
	if l == nil {
		return false
	}
	state, err := l.tpm.Lockout()
	return err == nil && state.Waiting
}

// change gives the lockout the authorization of next in place of that of
// current. A wrong current one blocks the lockout for its recovery time:
// current is checked before by the administrator mechanism.
func (l *tpmLockout) change(current, next string) error {
	if err := l.tpm.ChangeLockout(lockoutAuth(current), lockoutAuth(next)); err != nil {
		log.Printf("TPM lockout: not changed: %v", err)
		return errLockoutFailed
	}
	l.changed()
	return nil
}

// take sets the authorization of code on a TPM whose lockout has none: an
// administrator code just set, or one set before osixia-atoll-agent did this,
// at its next opening of the mode. Its failure leaves the code long.
func (l *tpmLockout) take(code string) {
	if l == nil || code == "" || l.held() {
		return
	}
	auth := lockoutAuth(code)
	if err := l.tpm.ChangeLockout(nil, auth); err != nil {
		log.Printf("TPM lockout: not set: %v", err)
		return
	}
	// The limit of the TPM, set by the authorization just put; failing, the
	// one it had stays, a PIN only if it is strict enough (vault_pin.go).
	if err := l.tpm.LockoutParameters(auth, lockoutMaxTries, lockoutInterval, lockoutRecovery); err != nil {
		log.Printf("TPM lockout: its limit not set: %v", err)
	}
	log.Printf("TPM lockout: set from the administrator code")
	l.changed()
}

// reset ends the wait of the TPM after too many wrong values by the
// administrator code, which nothing checks before: the administrator
// mechanism itself waits with the TPM. A wrong one blocks the lockout for
// lockoutRecovery.
func (l *tpmLockout) reset(code string) error {
	if l == nil || !l.held() {
		return errLockoutNone
	}
	err := l.tpm.LockoutReset(lockoutAuth(code))
	switch {
	case errors.Is(err, tpmseal.ErrAuth):
		return errLockoutWrong
	case errors.Is(err, tpmseal.ErrLockout):
		return errLockoutWait
	case err != nil:
		log.Printf("TPM lockout: not reset: %v", err)
		return errLockoutFailed
	}
	log.Printf("TPM lockout: the wait ended by the administrator code")
	return nil
}
