package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log"
	"os"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/diskerase"
	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// The authorization of the lockout of the TPM (ARCHITECTURE.md 12.10): on
// our ISO, with an administrator code, with or without a MDM, a random
// value with no link to the code, kept by the TPM itself in an NV index
// whose authorization is drawn from the code (tpmseal), so that no copy of
// agent/admin.json loses or gives it; read only after the code is checked,
// counted as any try by the lockout of the TPM; set once the code is,
// drawn again at each change of the code, emptied when it goes. It
// protects the limit of the tries that makes a PIN safe (vault_pin.go).
// Set, it forbids at once the clear of the TPM, which the first start
// could no longer do without it (diskseal.go), or at the next check of the
// code if that failed. Without an administrator code the TPM is left as it
// is, and in a session added to a Linux its TPM is not ours: no
// authorization, no PIN.

// lockoutTPM is the TPM.
type lockoutTPM interface {
	Lockout() (tpmseal.Lockout, error)
	ChangeLockout(old, auth []byte) error
	LockoutParameters(auth []byte, maxTries, interval, recovery uint32) error
	LockoutReset(auth []byte) error
	ClearForbidden() (bool, error)
	ForbidClear(auth []byte) error
	IndexMark(handle uint32) ([]byte, error)
	DefineIndex(handle uint32, mark, auth, data []byte) error
	WriteIndex(handle uint32, auth, data []byte) error
	ReadIndex(handle uint32, auth []byte) ([]byte, error)
	UndefineIndex(handle uint32) error
}

// The limit set with the authorization: lockoutMaxTries wrong values
// before the TPM waits, then one more each lockoutInterval seconds; a
// wrong authorization of the lockout waits lockoutRecovery seconds.
const (
	lockoutMaxTries = 10
	lockoutInterval = 600
	lockoutRecovery = 3600
)

// lockoutIndexes are the two NV indexes of the authorization, in the range
// of the owner beside the counters (tpmcounter): one holds it, the other
// takes it under the new code at a change of the code. Each holds the
// value the TPM is given, then, while the TPM may still hold it, the one
// of before (zero without).
var lockoutIndexes = diskerase.LockoutIndexes

const lockoutSize = 32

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
	// errLockoutPending refuses a change of the code while the TPM may
	// still hold the authorization of before the change before.
	errLockoutPending = errors.New("Le code administrateur ne peut pas changer pour le moment. Réessayez dans une heure ; si cela continue, contactez l’assistance.")
	// errLockoutNotKept: the TPM keeps no index for the administrator of
	// now, its lockout held by a value no one here knows, or by none.
	errLockoutNotKept = errors.New("TPM lockout: authorization not kept")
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

// lockoutMark marks the index of the administrator whose recovery key is
// public: which index is for the code of now, read without the code.
func lockoutMark(public []byte) []byte {
	h := sha256.New()
	h.Write([]byte("osixia-atoll lockout index v1\x00"))
	h.Write(public)
	return h.Sum(nil)
}

// lockoutIndexAuth is the authorization of the index under code: a digest
// of the code, as that of the object that keeps the secret of the code
// (recoverykey), the tries of both counted by the lockout of the TPM.
func lockoutIndexAuth(code string) []byte {
	h := sha256.New()
	h.Write([]byte("osixia-atoll lockout index auth v1\x00"))
	// The form checked by the administrator mechanism (admin.Canonical).
	h.Write([]byte(admin.Canonical(code)))
	return h.Sum(nil)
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

// free tells that the TPM answers and its lockout has no authorization, so
// that take may give it one.
func (l *tpmLockout) free() bool {
	if l == nil || tpmHeld {
		return false
	}
	state, err := l.tpm.Lockout()
	if err != nil {
		log.Printf("TPM lockout: %v", err)
		return false
	}
	return !state.Protected
}

// counting tells whether the TPM counts wrong values that the
// authorization may clear: it is held and counts some.
func (l *tpmLockout) counting() bool {
	s := l.state()
	return s.Protected && (s.Waiting || s.Failures > 0)
}

// find gives the index marked for public; false without one.
func (l *tpmLockout) find(public []byte) (uint32, bool, error) {
	mark := lockoutMark(public)
	for _, handle := range lockoutIndexes {
		m, err := l.tpm.IndexMark(handle)
		switch {
		case errors.Is(err, tpmseal.ErrNotOurs):
		case err != nil:
			return 0, false, err
		case m != nil && bytes.Equal(m, mark):
			return handle, true, nil
		}
	}
	return 0, false, nil
}

// tidy removes the indexes that are not for one of keep, all without one:
// that of a code changed or removed, or a new one a cut left behind, which
// the code of before or a code never set would open. keep are the
// recovery key of the code of now and, while a change waits for the MDM,
// that of the code drawn (admin.Rotation); a nil one keeps nothing.
func (l *tpmLockout) tidy(keep ...[]byte) {
	if l == nil || tpmHeld {
		return
	}
	var marks [][]byte
	for _, public := range keep {
		if public != nil {
			marks = append(marks, lockoutMark(public))
		}
	}
	for _, handle := range lockoutIndexes {
		m, err := l.tpm.IndexMark(handle)
		kept := false
		for _, mark := range marks {
			kept = kept || bytes.Equal(m, mark)
		}
		switch {
		case errors.Is(err, tpmseal.ErrNotOurs):
			continue
		case err != nil:
			log.Printf("TPM lockout: index %#x not read: %v", handle, err)
			continue
		case m == nil || kept:
			continue
		}
		if err := l.tpm.UndefineIndex(handle); err != nil {
			log.Printf("TPM lockout: index %#x of a code gone not removed: %v", handle, err)
			continue
		}
		log.Printf("TPM lockout: index %#x of a code gone removed", handle)
	}
}

// read gives what the index of the administrator of public holds, by
// code: the value given to the TPM, and the one of before while the TPM
// may still hold it, nil once it took the value. The code is checked
// before by the caller: a wrong one counts against the lockout of the
// TPM.
func (l *tpmLockout) read(public []byte, code string) (handle uint32, value, former []byte, err error) {
	handle, ok, err := l.find(public)
	if err != nil {
		return 0, nil, nil, err
	}
	if !ok {
		return 0, nil, nil, errLockoutNotKept
	}
	auth := lockoutIndexAuth(code)
	defer clear(auth)
	data, err := l.tpm.ReadIndex(handle, auth)
	if err != nil {
		return 0, nil, nil, err
	}
	defer clear(data)
	value = bytes.Clone(data[:lockoutSize])
	if rest := data[lockoutSize:]; !bytes.Equal(rest, make([]byte, len(rest))) {
		former = bytes.Clone(rest)
	}
	return handle, value, former, nil
}

// open gives the authorization the TPM holds, read from the index of the
// administrator of public by code, checked before. A change of the code
// left halfway is ended first: the TPM given the new value in place of the
// one of before, which the index then forgets; failing, the one of before
// is given, the TPM holding it still. errLockoutNotKept without an index.
func (l *tpmLockout) open(public []byte, code string) ([]byte, error) {
	handle, value, former, err := l.read(public, code)
	if err != nil || former == nil {
		return value, err
	}
	if !l.pass(former, value) {
		clear(value)
		return former, nil
	}
	clear(former)
	auth := lockoutIndexAuth(code)
	defer clear(auth)
	l.forget(handle, auth, value)
	l.changed()
	return value, nil
}

// forget writes value alone in the index at handle, by its authorization
// auth, the TPM no longer holding the one of before.
func (l *tpmLockout) forget(handle uint32, auth, value []byte) {
	data := make([]byte, tpmseal.IndexSize)
	defer clear(data)
	copy(data, value)
	if err := l.tpm.WriteIndex(handle, auth, data); err != nil {
		log.Printf("TPM lockout: the authorization of before not forgotten: %v", err)
	}
}

// take gives a TPM whose lockout has none a new authorization, kept in an
// index under code first: an administrator code just set or checked, its
// recovery key public. Without it, or failing, nothing: the code of a
// vault stays long. No change of the code may be waiting for the MDM, its
// index removed here (adminRecovery.takeLockout).
func (l *tpmLockout) take(public []byte, code string) {
	// Nor while the first start may still clear the TPM (tpm_held.go).
	if l == nil || tpmHeld || public == nil || code == "" || l.held() {
		return
	}
	l.tidy(public)
	// An index of this administrator holds a value the TPM did not take (a
	// cut): made again in its place.
	handle, ok, err := l.find(public)
	if err != nil {
		log.Printf("TPM lockout: not set: %v", err)
		return
	}
	for _, free := range lockoutIndexes {
		if ok {
			break
		}
		if m, err := l.tpm.IndexMark(free); err == nil && m == nil {
			handle, ok = free, true
		}
	}
	if !ok {
		log.Printf("TPM lockout: not set: no index free")
		return
	}
	data := make([]byte, tpmseal.IndexSize)
	defer clear(data)
	if _, err := rand.Read(data[:lockoutSize]); err != nil {
		log.Printf("TPM lockout: not drawn: %v", err)
		return
	}
	auth := lockoutIndexAuth(code)
	defer clear(auth)
	if err := l.tpm.DefineIndex(handle, lockoutMark(public), auth, data); err != nil {
		log.Printf("TPM lockout: not kept: %v", err)
		return
	}
	value := data[:lockoutSize]
	if err := l.tpm.ChangeLockout(nil, value); err != nil {
		log.Printf("TPM lockout: not set: %v", err)
		// Refused, or taken before a cut of the answer: known at the
		// next reading of the index.
		return
	}
	// The limit of the TPM, set by the authorization just put; failing, the
	// one it had stays, a PIN only if it is strict enough (vault_pin.go).
	if err := l.tpm.LockoutParameters(value, lockoutMaxTries, lockoutInterval, lockoutRecovery); err != nil {
		log.Printf("TPM lockout: its limit not set: %v", err)
	}
	log.Printf("TPM lockout: set")
	l.forbidClear(value)
	l.changed()
}

// forbidClear forbids the clear of the TPM by the authorization auth of
// its lockout, when the TPM does not already: failing, asked again at the
// next check of the administrator code (adminRecovery.forbidClear).
func (l *tpmLockout) forbidClear(auth []byte) bool {
	if forbidden, err := l.tpm.ClearForbidden(); err != nil || forbidden {
		if err != nil {
			log.Printf("TPM lockout: ban of the clear not read: %v", err)
		}
		return forbidden
	}
	if err := l.tpm.ForbidClear(auth); err != nil {
		log.Printf("TPM lockout: clear of the TPM not forbidden: %v", err)
		return false
	}
	log.Printf("TPM lockout: clear of the TPM forbidden to the system")
	return true
}

// remove empties the authorization, read by code, checked before, before
// the administrator code goes; its index goes after the code
// (tpmLockout.tidy). Held by a value not kept: left as it is.
func (l *tpmLockout) remove(public []byte, code string) error {
	auth, err := l.open(public, code)
	switch {
	case errors.Is(err, errLockoutNotKept):
		log.Printf("TPM lockout: held, its authorization not kept")
		return nil
	case err != nil:
		log.Printf("TPM lockout: not read: %v", err)
		return errLockoutFailed
	}
	defer clear(auth)
	if err := l.tpm.ChangeLockout(auth, nil); err != nil {
		log.Printf("TPM lockout: not emptied: %v", err)
		return errLockoutFailed
	}
	log.Printf("TPM lockout: emptied")
	l.changed()
	return nil
}

// lockoutMove is a change of the code under way for the authorization:
// the index it goes to, its authorization under the new code, the new
// value and the one the TPM holds until it takes the new one.
type lockoutMove struct {
	to                  uint32
	auth, value, former []byte
}

func (m *lockoutMove) clear() {
	if m != nil {
		clear(m.auth)
		clear(m.value)
		clear(m.former)
	}
}

// prepare, at a change of the code, the code of now (current) checked and
// the new pair drawn (admin.Change), writes in the other index, under the
// new code and marked for public, the pair of the new code, a new value
// beside the one the TPM holds: before the file takes the new code, so
// that the code of before or the new one always reads what the TPM holds.
// A change left halfway is ended first, refused while the TPM may still
// hold its value of before. Nil: nothing to bring, the TPM holding no
// value kept for the code of before (take, then).
func (l *tpmLockout) prepare(before, public []byte, current, next string) (*lockoutMove, error) {
	if l == nil || tpmHeld || before == nil {
		return nil, nil
	}
	_, ok, err := l.find(before)
	if err != nil {
		log.Printf("TPM lockout: %v", err)
		return nil, admin.ErrUnavailable
	}
	if !ok || !l.held() {
		return nil, nil
	}
	from, value, former, err := l.read(before, current)
	switch {
	case errors.Is(err, tpmseal.ErrLockout):
		return nil, admin.ErrTPMWait
	case err != nil:
		log.Printf("TPM lockout: not read: %v", err)
		return nil, admin.ErrUnavailable
	}
	if former != nil {
		passed := l.pass(former, value)
		clear(former)
		if !passed {
			clear(value)
			return nil, errLockoutPending
		}
		// Forgotten here too, should the change stop before the file.
		auth := lockoutIndexAuth(current)
		l.forget(from, auth, value)
		clear(auth)
	}
	to := lockoutIndexes[0]
	if from == to {
		to = lockoutIndexes[1]
	}
	data := make([]byte, tpmseal.IndexSize)
	defer clear(data)
	if _, err := rand.Read(data[:lockoutSize]); err != nil {
		clear(value)
		return nil, admin.ErrUnavailable
	}
	copy(data[lockoutSize:], value)
	m := &lockoutMove{to: to, auth: lockoutIndexAuth(next), value: bytes.Clone(data[:lockoutSize]), former: value}
	if err := l.tpm.DefineIndex(to, lockoutMark(public), m.auth, data); err != nil {
		log.Printf("TPM lockout: not brought under the new code: %v", err)
		m.clear()
		return nil, admin.ErrUnavailable
	}
	return m, nil
}

// finish, the new code written, gives the TPM the new value in place of
// the one of before, which the index then forgets, and removes the index
// of the code of before (public, the recovery key of now; nil once the
// code went). A cut, or a refusal of the TPM, leaves both values in the
// index of the new code: the next reading ends the change (open).
func (l *tpmLockout) finish(m *lockoutMove, public []byte) {
	if l == nil || tpmHeld {
		return
	}
	if m != nil && l.pass(m.former, m.value) {
		l.forget(m.to, m.auth, m.value)
		l.changed()
	}
	l.tidy(public)
}

// pass gives the TPM auth in place of former, the authorization drawn at
// a change of the code in place of the one of before; true once the TPM
// no longer holds former: it took auth, or refused former, holding auth
// already (a cut after it took it) or a value not kept, and a refusal
// costs the recovery time of the lockout. False: not known, asked again
// at the next reading of the index.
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
		// A wrong one is a TPM and an index that disagree: it costs the
		// recovery time of the lockout.
		log.Printf("TPM lockout: not reset: %v", err)
		return errLockoutNotReset
	}
	log.Printf("TPM lockout: its count cleared after the administrator code")
	return nil
}

// bring, after a use of the code of now (current, its recovery key before),
// checked, copies the authorization the TPM holds into the other index,
// under the code drawn (next) and marked for its recovery key public: a
// change of the code waiting for the MDM (adminRecovery.used). The TPM
// keeps the same value, never given anew, so that the confirmation of the
// MDM, which comes without any code, has nothing to ask the TPM: the code
// of now and the one drawn read the same value until then. Refused while a
// change of before is not ended, the TPM perhaps holding its former value.
// Nothing to bring when the TPM holds no value kept for the code of now:
// the code drawn gets one at its first check (take).
func (l *tpmLockout) bring(before, public []byte, current, next string) error {
	if l == nil || tpmHeld || before == nil {
		return nil
	}
	from, ok, err := l.find(before)
	if err != nil {
		log.Printf("TPM lockout: %v", err)
		return admin.ErrUnavailable
	}
	if !ok || !l.held() {
		return nil
	}
	// Any other index: of a change dropped, or left by a cut.
	l.tidy(before)
	_, value, former, err := l.read(before, current)
	switch {
	case errors.Is(err, tpmseal.ErrLockout):
		return admin.ErrTPMWait
	case err != nil:
		log.Printf("TPM lockout: not read: %v", err)
		return admin.ErrUnavailable
	}
	defer clear(value)
	if former != nil {
		clear(former)
		return errLockoutPending
	}
	to := lockoutIndexes[0]
	if from == to {
		to = lockoutIndexes[1]
	}
	data := make([]byte, tpmseal.IndexSize)
	defer clear(data)
	copy(data, value)
	auth := lockoutIndexAuth(next)
	defer clear(auth)
	if err := l.tpm.DefineIndex(to, lockoutMark(public), auth, data); err != nil {
		log.Printf("TPM lockout: not brought under the code drawn: %v", err)
		return admin.ErrUnavailable
	}
	return nil
}
