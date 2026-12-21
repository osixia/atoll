package main

import (
	"errors"
	"log"
	"os"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// The authorization of the lockout of the TPM (ARCHITECTURE.md 12.10): on
// our ISO, with an administrator code, with or without a MDM, a random
// value with no link to the code, kept by internal/admin sealed for the
// recovery key and opened only after the code is checked; set once the
// code is, drawn again with the pair at each change of the code, emptied
// when it goes. It protects the limit of the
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
// wrong authorization of the lockout waits lockoutRecovery seconds.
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
	errLockoutNone     = errors.New("Cet ordinateur n’a rien à débloquer.")
	errLockoutWait     = errors.New("Cet ordinateur attend encore avant de pouvoir être débloqué. Réessayez dans une heure.")
	errLockoutNotReset = errors.New("Cet ordinateur n’a pas pu être débloqué. Réessayez dans une heure ; si cela continue, contactez l’assistance.")
	errLockoutFailed   = errors.New("Le code administrateur n’a pas pu être retiré de cet ordinateur. Réessayez dans une heure ; si cela continue, contactez l’assistance.")
)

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

// state is the limit of the TPM, its zero value when it does not answer.
func (l *tpmLockout) state() tpmseal.Lockout {
	if l == nil {
		return tpmseal.Lockout{}
	}
	state, err := l.tpm.Lockout()
	if err != nil {
		log.Printf("TPM lockout: %v", err)
		return tpmseal.Lockout{}
	}
	return state
}

// held tells whether the authorization is set: on our ISO only
// osixia-atoll-agent sets it.
func (l *tpmLockout) held() bool { return l.state().Protected }

// counting tells whether the TPM counts wrong values that the
// authorization may clear: it is held and counts some.
func (l *tpmLockout) counting() bool {
	s := l.state()
	return s.Protected && (s.Waiting || s.Failures > 0)
}

// take gives a TPM whose lockout has none a new authorization, drawn and
// kept by the administrator first: an administrator code just set, or one
// set before, at its next check. Without the recovery key, or failing,
// nothing: the code of a vault stays long.
func (l *tpmLockout) take(a *admin.Admin) {
	if l == nil || a.RecoveryPublic() == nil || l.held() {
		return
	}
	auth, err := a.NewLockout()
	if err != nil {
		log.Printf("TPM lockout: not drawn: %v", err)
		return
	}
	defer clear(auth)
	if err := l.tpm.ChangeLockout(nil, auth); err != nil {
		log.Printf("TPM lockout: not set: %v", err)
		return
	}
	// The limit of the TPM, set by the authorization just put; failing, the
	// one it had stays, a PIN only if it is strict enough (vault_pin.go).
	if err := l.tpm.LockoutParameters(auth, lockoutMaxTries, lockoutInterval, lockoutRecovery); err != nil {
		log.Printf("TPM lockout: its limit not set: %v", err)
	}
	log.Printf("TPM lockout: set")
	l.changed()
}

// remove empties the authorization auth, before the administrator code
// goes.
func (l *tpmLockout) remove(auth []byte) error {
	if err := l.tpm.ChangeLockout(auth, nil); err != nil {
		log.Printf("TPM lockout: not emptied: %v", err)
		return errLockoutFailed
	}
	log.Printf("TPM lockout: emptied")
	l.changed()
	return nil
}

// pass gives the TPM auth in place of former, the authorization drawn at
// a change of the code in place of the one of before; true once the TPM
// no longer holds former: it took auth, or refused former, holding auth
// already (a cut after it took it) or a value not kept, and a refusal
// costs the recovery time of the lockout. False: not known, asked again
// at the next check of the code.
func (l *tpmLockout) pass(former, auth []byte) bool {
	err := l.tpm.ChangeLockout(former, auth)
	switch {
	case err == nil:
		log.Printf("TPM lockout: changed with the administrator code")
		return true
	case errors.Is(err, tpmseal.ErrAuth):
		log.Printf("TPM lockout: the authorization of before refused, the one of now held already or one not kept")
		return true
	}
	log.Printf("TPM lockout: not changed: %v", err)
	return false
}

// reset clears the count of the wrong values of the TPM, and so its wait,
// by the authorization auth.
func (l *tpmLockout) reset(auth []byte) error {
	err := l.tpm.LockoutReset(auth)
	switch {
	case errors.Is(err, tpmseal.ErrLockout):
		return errLockoutWait
	case err != nil:
		// A wrong one is a TPM and a file that disagree: it costs the
		// recovery time of the lockout.
		log.Printf("TPM lockout: not reset: %v", err)
		return errLockoutNotReset
	}
	log.Printf("TPM lockout: its count cleared after the administrator code")
	return nil
}
