// Package admin owns the administrator authorization and its recovery key.
// The same protected random secret checks the code and encrypts the recovery
// key (ARCHITECTURE.md 12.10). No offline verifier is stored with a TPM.
package admin

import (
	"bytes"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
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
)

type State struct {
	Protected, Open   bool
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
			len(a.f.Initial) != 0 && (a.f.Key != nil || !validInitial(a.f.Initial)) {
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
func (a *Admin) State() State  { a.mu.Lock(); defer a.mu.Unlock(); return a.state() }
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
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f.Key == nil && !a.blocked {
		return nil, ErrNoRecovery
	}
	var key hpke.PrivateKey
	err := a.attempt(code, func() error { var e error; key, e = a.f.Key.Private(code, a.sealer); return e })
	if err != nil {
		return nil, err
	}
	log.Print("administrator: access to recovery key authorized")
	return key, nil
}

// SetCode is for initialization or removal on a computer without dependent
// vaults. Production changes go through ChangeCode with the dependency check.
func (a *Admin) SetCode(code string) error { return a.ChangeCode("", code, false) }
func (a *Admin) ChangeCode(current, next string, hasVaults bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if !a.state().Open {
		return ErrNeedsOn
	}
	if next == "" && a.f.Key != nil && hasVaults {
		return ErrRecoveryKept
	}
	if next != "" {
		if len(next) > MaxCode {
			return ErrLong
		}
		if !utf8.ValidString(next) || utf8.RuneCountInString(next) < MinCode {
			return ErrShort
		}
	}
	var key *recoverykey.File
	if a.f.Key == nil {
		if next == "" {
			return nil
		}
		k, err := recoverykey.Create(next, a.sealer)
		if err != nil {
			log.Printf("administrator protection creation: %v", err)
			return ErrUnavailable
		}
		key = &k
	} else if next != "" {
		var k recoverykey.File
		err := a.attempt(current, func() error { var e error; k, e = a.f.Key.Rewrap(current, next, a.sealer); return e })
		if err != nil {
			return err
		}
		key = &k
	}
	before := a.f
	a.f = file{Version: version, Key: key}
	if err := a.save(); err != nil {
		// An error after rename can mean either state is durable. Close this
		// instance until it is reopened; never overwrite the committed candidate.
		a.f = before
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	if key == nil {
		a.until = time.Time{}
	} else if before.Key == nil {
		a.begin()
	}
	return nil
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
