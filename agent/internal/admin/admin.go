// Package admin owns the administrator authorization and its recovery key.
// The same protected random secret checks the code and encrypts the recovery
// key (ARCHITECTURE.md 12.10). No offline verifier is stored with a TPM.
package admin

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/tpmseal"
	"github.com/osixia/atoll/contracts/orgfile"
)

const maxDuration = 15 * time.Minute
const (
	MinCode = 8
	MaxCode = 256
)
const (
	freeTries  = 5
	firstWait  = 30 * time.Second
	maxWait    = time.Hour
	maxRefused = 1 << 20
	maxFile    = 64 << 10
	version    = 2
)

var (
	ErrWrong        = errors.New("Ce code n’est pas le bon.")
	ErrWait         = errors.New("Trop d’essais : réessayez un peu plus tard.")
	ErrShort        = fmt.Errorf("Choisissez un code de %d caractères au moins.", MinCode)
	ErrLong         = errors.New("Ce code est trop long.")
	ErrNeedsOn      = errors.New("Ouvrez d’abord le mode administrateur.")
	ErrUnavailable  = errors.New("La protection du code administrateur ne répond pas. Réessayez plus tard.")
	ErrTPMWait      = errors.New("Cet ordinateur doit attendre avant de vérifier un autre code. Réessayez plus tard.")
	ErrRecoveryKept = errors.New("Des espaces ne peuvent être récupérés qu’avec ce code : il peut changer, pas disparaître.")
	ErrNoRecovery   = errors.New("Cet ordinateur n’a pas de clé de récupération de l’administrateur.")
	// ErrNoLockout: no authorization of the lockout of the TPM is kept.
	ErrNoLockout = errors.New("administrator: no lockout authorization kept")
	// ErrLockoutPending: the TPM may still hold the authorization of the
	// lockout of before the last change of the code; settled first.
	ErrLockoutPending = errors.New("administrator: lockout authorization change pending")
	ErrTooManyFormer  = errors.New("Des espaces n’ont pas été ouverts depuis plusieurs changements de ce code : ouvrez-les avant de le changer encore.")
	// ErrCodeRequired refuses removing the code the organization requires
	// (RequireCode).
	ErrCodeRequired = errors.New("Votre organisation demande un code administrateur sur cet ordinateur : il peut changer, pas disparaître.")
)

type State struct {
	Protected, Open bool
	// CodeRequired: the organization requires a code (RequireCode) and
	// none is set; the reserved functions stay closed until one is.
	CodeRequired      bool
	Until, RetryAfter time.Time
}
type file struct {
	Version int               `json:"version"`
	Key     *recoverykey.File `json:"key,omitempty"`
	Refused int               `json:"refused,omitempty"`
	// Initial is the print of the initial administrator code of the
	// organization file (orgfile.AdministratorCodePrint), while no code is
	// set: the computer protected by it, the code recognised at its first
	// use, then protected as any (Key), the print forgotten.
	Initial []byte `json:"initial,omitempty"`
	// Lockout is the authorization of the lockout of the TPM, drawn at
	// random and sealed for the recovery key (recoverykey.SealLockout,
	// ARCHITECTURE.md 12.10): opened only with it, after the code is
	// checked; a change of the code draws another one with the pair.
	Lockout []byte `json:"lockout,omitempty"`
	// FormerLockout is the authorization the TPM held before the last
	// change of the code, sealed for the recovery key of now, kept until
	// the TPM takes Lockout in its place (ARCHITECTURE.md 12.10).
	FormerLockout []byte `json:"formerLockout,omitempty"`
}
type Admin struct {
	path             string
	now              func() time.Time
	mu               sync.Mutex
	f                file
	duration         time.Duration
	opened           time.Time
	until, waitUntil time.Time
	sealer           recoverykey.Sealer
	blocked          bool
	// require tells whether the organization requires a code
	// (RequireCode); read outside mu, never under it.
	require atomic.Pointer[func() bool]
}

// Open initializes an unprotected computer once. Missing or invalid state
// after initialization returns a closed Admin as well as the error, so other
// services can still run. The separate marker detects loss of this file, not
// malicious rollback of the whole disk (the monotonic state is still a target).
func Open(path string, sealer ...recoverykey.Sealer) (*Admin, error) {
	a := &Admin{path: path, now: time.Now, duration: maxDuration, f: file{Version: version}}
	if len(sealer) > 0 {
		a.sealer = sealer[0]
	}
	bad := func(err error) (*Admin, error) { a.blocked = true; return a, err }
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		if _, e := os.Lstat(path + ".initialized"); !errors.Is(e, os.ErrNotExist) {
			return bad(errors.New("administrator state missing after initialization"))
		}
		// A legacy recovery key must never turn into an unprotected computer.
		if _, e := os.Lstat(filepath.Join(filepath.Dir(path), "recovery-key.json")); !errors.Is(e, os.ErrNotExist) {
			return bad(errors.New("administrator protection must be recreated"))
		}
		if err = a.save(); err != nil {
			return bad(err)
		}
	} else if err != nil {
		return bad(err)
	} else {
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Size() > maxFile {
			f.Close()
			return bad(errors.New("administrator state must be a bounded regular file"))
		}
		data, e := io.ReadAll(io.LimitReader(f, maxFile+1))
		f.Close()
		if e != nil || len(data) > maxFile {
			return bad(errors.New("administrator state not readable"))
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		var tail any
		if d.Decode(&a.f) != nil || d.Decode(&tail) != io.EOF || a.f.Version != version || a.f.Refused < 0 || a.f.Refused > maxRefused || a.f.Key != nil && !a.f.Key.Valid() || a.f.Key == nil && len(a.f.Initial) == 0 && a.f.Refused != 0 ||
			len(a.f.Initial) != 0 && (a.f.Key != nil || !validInitial(a.f.Initial)) ||
			len(a.f.Lockout) != 0 && (a.f.Key == nil || len(a.f.Lockout) != recoverykey.LockoutSealedSize) ||
			len(a.f.FormerLockout) != 0 && (len(a.f.Lockout) == 0 || len(a.f.FormerLockout) != recoverykey.LockoutSealedSize) {
			return bad(errors.New("administrator protection invalid or obsolete"))
		}
	}
	// Write the marker only after the initial state has been committed.
	if err := writeFile(path+".initialized", []byte("2\n")); err != nil {
		return bad(err)
	}
	if a.f.Refused >= freeTries {
		a.waitUntil = a.now().Add(waitAfter(a.f.Refused))
	}
	return a, nil
}
func waitAfter(n int) time.Duration { return min(firstWait<<min(max(n-freeTries, 0), 7), maxWait) }
func (a *Admin) state() State {
	s := State{Protected: a.blocked || a.f.Key != nil || len(a.f.Initial) != 0}
	if !a.blocked {
		s.Open = !s.Protected || a.now().Before(a.until)
	}
	if s.Open && s.Protected {
		s.Until = a.until
	}
	if a.now().Before(a.waitUntil) {
		s.RetryAfter = a.waitUntil
	}
	return s
}
func (a *Admin) State() State {
	required := a.required()
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.state()
	// Without a code, a computer the organization requires one of is not
	// open to all: closed until a code is set (ARCHITECTURE.md 1, 7.3).
	if required && !s.Protected {
		s.Open, s.CodeRequired = false, true
	}
	return s
}

// RequireCode makes required tell whether the organization requires an
// administrator code, a use Diffusion Restreinte (ARCHITECTURE.md 7.3):
// then, without one, no reserved function is allowed, and the code set
// cannot be removed. required is called without the lock of a, so that
// it may take its own (that of the policies).
func (a *Admin) RequireCode(required func() bool) { a.require.Store(&required) }

func (a *Admin) required() bool {
	f := a.require.Load()
	return f != nil && (*f)()
}

func (a *Admin) Allowed() bool { return a.State().Open }
func (a *Admin) Lock()         { a.mu.Lock(); defer a.mu.Unlock(); a.until = time.Time{} }

// SetDurationMinutes applies a shorter limit from the original opening.
// Only a fresh authorization can extend the deadline.
func (a *Admin) SetDurationMinutes(minutes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.duration = time.Duration(min(max(minutes, 1), int(maxDuration/time.Minute))) * time.Minute
	if limit := a.opened.Add(a.duration); limit.Before(a.until) {
		a.until = limit
	}
}

func (a *Admin) begin() {
	a.opened = a.now()
	a.until = a.opened.Add(a.duration)
}

// attempt persists a charge BEFORE checking the code, so a killed process
// cannot regain a try. Only an authenticated success clears the charge.
func (a *Admin) attempt(code string, check func() error) error {
	if a.blocked {
		return ErrUnavailable
	}
	if a.f.Key == nil && len(a.f.Initial) == 0 {
		return ErrWrong
	}
	if a.now().Before(a.waitUntil) {
		return ErrWait
	}
	a.f.Refused = min(a.f.Refused+1, maxRefused)
	if a.f.Refused >= freeTries {
		a.waitUntil = a.now().Add(waitAfter(a.f.Refused))
	}
	if err := a.save(); err != nil {
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	var err error
	if len(code) > MaxCode || !utf8.ValidString(code) {
		err = recoverykey.ErrWrongCode
	} else {
		err = check()
	}
	if err != nil {
		switch {
		case errors.Is(err, recoverykey.ErrWrongCode):
			return ErrWrong
		case errors.Is(err, tpmseal.ErrLockout):
			return ErrTPMWait
		default:
			log.Printf("administrator protection: %v", err)
			return ErrUnavailable
		}
	}
	// Commit the success before giving the caller any authority or secret.
	a.f.Refused = 0
	a.waitUntil = time.Time{}
	if err := a.save(); err != nil {
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	return nil
}
func (a *Admin) Unlock(code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if a.f.Key == nil && len(a.f.Initial) == 0 {
		return nil
	}
	if err := a.verify(code); err != nil {
		return err
	}
	a.begin()
	log.Print("administrator: mode opened with administrator code")
	return nil
}
func (a *Admin) Check(code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verify(code)
}

// verify checks code, counting it: against the protected code, or the
// initial print, whose code it then protects as any, the print forgotten.
func (a *Admin) verify(code string) error {
	if a.f.Key != nil || len(a.f.Initial) == 0 {
		return a.attempt(code, func() error { return a.f.Key.Verify(code, a.sealer) })
	}
	if err := a.attempt(code, func() error {
		if !orgfile.AdministratorCodeMatches(a.f.Initial, code) {
			return recoverykey.ErrWrongCode
		}
		return nil
	}); err != nil {
		return err
	}
	if !utf8.ValidString(code) || utf8.RuneCountInString(code) < MinCode {
		return ErrShort
	}
	k, err := recoverykey.Create(code, a.sealer)
	if err != nil {
		log.Printf("administrator protection creation: %v", err)
		return ErrUnavailable
	}
	before := a.f
	a.f = file{Version: version, Key: &k}
	if err := a.save(); err != nil {
		a.f = before
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	log.Print("administrator: initial code of the organization file recognised, now protected")
	return nil
}

// initialSize is that of a print of orgfile.AdministratorCodePrint.
const initialSize = 48

func validInitial(print []byte) bool { return len(print) == initialSize }

// SetInitial keeps print, the initial administrator code of the
// organization file, on a computer that has no code yet; nil forgets one
// not used yet. A code set stays.
func (a *Admin) SetInitial(print []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if a.f.Key != nil || bytes.Equal(print, a.f.Initial) {
		return nil
	}
	if len(print) != 0 && len(print) != initialSize {
		return errors.New("administrator: invalid initial code print")
	}
	before := a.f
	a.f.Initial = bytes.Clone(print)
	if len(print) == 0 {
		a.f.Initial, a.f.Refused, a.waitUntil = nil, 0, time.Time{}
	}
	if err := a.save(); err != nil {
		a.f = before
		return err
	}
	return nil
}
func (a *Admin) RecoveryPublic() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked || a.f.Key == nil {
		return nil
	}
	return bytes.Clone(a.f.Key.Public)
}
func (a *Admin) RecoveryPrivate(code string) (hpke.PrivateKey, error) {
	keys, err := a.RecoveryKeys(code)
	return keys.Current(), err
}

// RecoveryKeys gives the recovery key of now and the former ones still
// kept (recoverykey.Renew) to the administrator code, checked and counted
// as any.
func (a *Admin) RecoveryKeys(code string) (recoverykey.Keys, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f.Key == nil && !a.blocked {
		return nil, ErrNoRecovery
	}
	var keys recoverykey.Keys
	err := a.attempt(code, func() error { var e error; keys, e = a.f.Key.Keys(code, a.sealer); return e })
	if err != nil {
		return nil, err
	}
	log.Print("administrator: access to recovery key authorized")
	return keys, nil
}

// FormerPrints are the prints of the former recovery keys still kept.
func (a *Admin) FormerPrints() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked || a.f.Key == nil {
		return nil
	}
	return a.f.Key.FormerPrints()
}

// Forget drops the former recovery keys for which keep tells that nothing
// is sealed any more; no code needed.
func (a *Admin) Forget(keep func(print string) bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked || a.f.Key == nil {
		return nil
	}
	k, changed := a.f.Key.Forget(keep)
	if !changed {
		return nil
	}
	before := a.f
	a.f.Key = &k
	if err := a.save(); err != nil {
		a.f = before
		return err
	}
	log.Print("administrator: former recovery key forgotten")
	return nil
}

// NewLockout draws a new authorization of the lockout of the TPM and keeps
// it sealed for the recovery key, durably, before the TPM is given it: a
// cut in between leaves a value the TPM does not have, replaced at the
// next one. No code: sealing needs only the public key.
func (a *Admin) NewLockout() ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return nil, ErrUnavailable
	}
	if a.f.Key == nil {
		return nil, ErrNoRecovery
	}
	auth := make([]byte, recoverykey.LockoutSize)
	if _, err := rand.Read(auth); err != nil {
		return nil, err
	}
	sealed, err := recoverykey.SealLockout(a.f.Key.Public, auth)
	if err != nil {
		clear(auth)
		return nil, err
	}
	before := a.f
	a.f.Lockout, a.f.FormerLockout = sealed, nil
	if err := a.save(); err != nil {
		// Either file may be durable: the TPM, not given this one, keeps
		// none, and the next drawing replaces both.
		a.f = before
		clear(auth)
		return nil, err
	}
	return auth, nil
}

// LockoutAuth gives the authorization of the lockout of the TPM to the
// administrator code, checked and counted as any.
func (a *Admin) LockoutAuth(code string) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f.Key == nil && !a.blocked {
		return nil, ErrNoRecovery
	}
	if len(a.f.Lockout) == 0 && !a.blocked {
		return nil, ErrNoLockout
	}
	var key hpke.PrivateKey
	if err := a.attempt(code, func() error { var e error; key, e = a.f.Key.Private(code, a.sealer); return e }); err != nil {
		return nil, err
	}
	return a.lockoutWith(key)
}

// LockoutWith opens the authorization of the lockout of the TPM with the
// recovery key, already given to the administrator code.
func (a *Admin) LockoutWith(key hpke.PrivateKey) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return nil, ErrUnavailable
	}
	if len(a.f.Lockout) == 0 {
		return nil, ErrNoLockout
	}
	return a.lockoutWith(key)
}

// LockoutPending tells whether the TPM may still hold the authorization
// of before the last change of the code.
func (a *Admin) LockoutPending() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.blocked && len(a.f.FormerLockout) != 0
}

// PendingLockout opens, with the recovery key of now, the authorization of
// the lockout of before the last change of the code and the one of now.
func (a *Admin) PendingLockout(key hpke.PrivateKey) (former, auth []byte, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return nil, nil, ErrUnavailable
	}
	if len(a.f.FormerLockout) == 0 {
		return nil, nil, ErrNoLockout
	}
	former, err = recoverykey.OpenLockout(key, a.f.FormerLockout)
	if err != nil {
		log.Printf("administrator protection: %v", err)
		return nil, nil, ErrUnavailable
	}
	auth, err = a.lockoutWith(key)
	if err != nil {
		clear(former)
		return nil, nil, err
	}
	return former, auth, nil
}

// LockoutSettled forgets the authorization of the lockout of before, once
// the TPM no longer holds it.
func (a *Admin) LockoutSettled() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if len(a.f.FormerLockout) == 0 {
		return nil
	}
	before := a.f
	a.f.FormerLockout = nil
	if err := a.save(); err != nil {
		a.f = before
		return err
	}
	return nil
}

func (a *Admin) lockoutWith(key hpke.PrivateKey) ([]byte, error) {
	auth, err := recoverykey.OpenLockout(key, a.f.Lockout)
	if err != nil {
		log.Printf("administrator protection: %v", err)
		return nil, ErrUnavailable
	}
	return auth, nil
}

// SetCode is for initialization or removal on a computer without dependent
// vaults. Production changes go through ChangeCode with the dependency check.
func (a *Admin) SetCode(code string) error { return a.ChangeCode("", code, false) }

// ChangeCode is Change keeping every former recovery key.
func (a *Admin) ChangeCode(current, next string, hasVaults bool) error {
	change, err := a.Change(current, next, hasVaults, nil)
	clear(change.Former)
	clear(change.Auth)
	return err
}

// LockoutChange is what a change of the code did to the authorization of
// the lockout of the TPM: Former, the one kept before, to be replaced in
// the TPM by Auth, the one drawn; both nil when none was kept.
type LockoutChange struct{ Former, Auth []byte }

// Change sets, changes or removes the code. A change draws a new pair of
// recovery (recoverykey.Renew), keeping the former keys for which keep
// tells that something is sealed (nil: all), and a new authorization of
// the lockout, written with the one it replaces, both sealed for the new
// pair, in the same atomic write: the caller then gives the TPM the new
// one (LockoutChange) and calls LockoutSettled once it took it.
func (a *Admin) Change(current, next string, hasVaults bool, keep func(print string) bool) (LockoutChange, error) {
	required := a.required()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return LockoutChange{}, ErrUnavailable
	}
	if !a.state().Open {
		return LockoutChange{}, ErrNeedsOn
	}
	if next == "" && a.f.Key != nil && required {
		return LockoutChange{}, ErrCodeRequired
	}
	if next == "" && a.f.Key != nil && hasVaults {
		return LockoutChange{}, ErrRecoveryKept
	}
	if next != "" {
		if len(next) > MaxCode {
			return LockoutChange{}, ErrLong
		}
		if !utf8.ValidString(next) || utf8.RuneCountInString(next) < MinCode {
			return LockoutChange{}, ErrShort
		}
	}
	// The TPM may still hold the authorization of before the last change:
	// settled first, never one more left behind.
	if next != "" && len(a.f.FormerLockout) != 0 {
		return LockoutChange{}, ErrLockoutPending
	}
	var key *recoverykey.File
	var change LockoutChange
	var lockout, former []byte
	if a.f.Key == nil {
		if next == "" {
			return LockoutChange{}, nil
		}
		k, err := recoverykey.Create(next, a.sealer)
		if err != nil {
			log.Printf("administrator protection creation: %v", err)
			return LockoutChange{}, ErrUnavailable
		}
		key = &k
	} else if next != "" {
		kept := 0
		for _, print := range append(a.f.Key.FormerPrints(), recoverykey.Print(a.f.Key.Public)) {
			if keep == nil || keep(print) {
				kept++
			}
		}
		if kept > recoverykey.MaxFormer {
			return LockoutChange{}, ErrTooManyFormer
		}
		var k recoverykey.File
		var keys recoverykey.Keys
		err := a.attempt(current, func() error { var e error; k, keys, e = a.f.Key.Renew(current, next, a.sealer, keep); return e })
		if err != nil {
			return LockoutChange{}, err
		}
		key = &k
		// The authorization of the lockout follows the pair: a new one,
		// written with the one the TPM holds until it takes the new one,
		// both for the new pair alone.
		if len(a.f.Lockout) != 0 {
			if change, lockout, former, err = a.renewLockout(keys.Current(), k.Public); err != nil {
				log.Printf("administrator protection: %v", err)
				return LockoutChange{}, ErrUnavailable
			}
		}
	}
	before := a.f
	a.f = file{Version: version, Key: key, Lockout: lockout, FormerLockout: former}
	if err := a.save(); err != nil {
		// An error after rename can mean either state is durable. Close this
		// instance until it is reopened; never overwrite the committed candidate.
		a.f = before
		a.blocked = true
		a.until = time.Time{}
		clear(change.Former)
		clear(change.Auth)
		return LockoutChange{}, ErrUnavailable
	}
	if key == nil {
		a.until = time.Time{}
	} else if before.Key == nil {
		a.begin()
	}
	if key != nil && before.Key != nil {
		log.Print("administrator: code changed, new recovery key")
	}
	return change, nil
}

// renewLockout opens the authorization of the lockout kept, with private,
// the recovery key of before, draws a new one, and seals both for public,
// that of the new pair.
func (a *Admin) renewLockout(private hpke.PrivateKey, public []byte) (change LockoutChange, lockout, former []byte, err error) {
	old, err := recoverykey.OpenLockout(private, a.f.Lockout)
	if err != nil {
		return LockoutChange{}, nil, nil, err
	}
	auth := make([]byte, recoverykey.LockoutSize)
	if _, err := rand.Read(auth); err != nil {
		clear(old)
		return LockoutChange{}, nil, nil, err
	}
	if lockout, err = recoverykey.SealLockout(public, auth); err == nil {
		former, err = recoverykey.SealLockout(public, old)
	}
	if err != nil {
		clear(old)
		clear(auth)
		return LockoutChange{}, nil, nil, err
	}
	return LockoutChange{Former: old, Auth: auth}, lockout, former, nil
}
func (a *Admin) save() error {
	b, err := json.Marshal(a.f)
	if err != nil {
		return err
	}
	return writeFile(a.path, b)
}
func writeFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".admin-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
