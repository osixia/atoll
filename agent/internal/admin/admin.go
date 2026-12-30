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
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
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
	// maxFile bounds the file: two protections, with their former
	// keys, while a change of the code waits (rotation.go), and the
	// floors (floors.go).
	maxFile = 320 << 10
	version = 2
)

var (
	ErrWrong         = errors.New("Ce code n’est pas le bon.")
	ErrWait          = errors.New("Trop d’essais : réessayez un peu plus tard.")
	ErrShort         = fmt.Errorf("Choisissez un code de %d caractères au moins.", MinCode)
	ErrLong          = errors.New("Ce code est trop long.")
	ErrNeedsOn       = errors.New("Ouvrez d’abord le mode administrateur.")
	ErrUnavailable   = errors.New("La protection du code administrateur ne répond pas. Réessayez plus tard.")
	ErrTPMWait       = errors.New("Cet ordinateur doit attendre avant de vérifier un autre code. Réessayez plus tard.")
	ErrRecoveryKept  = errors.New("Des espaces ne peuvent être récupérés qu’avec ce code : il peut changer, pas disparaître.")
	ErrNoRecovery    = errors.New("Cet ordinateur n’a pas de clé de récupération de l’administrateur.")
	ErrTooManyFormer = errors.New("Des espaces n’ont pas été ouverts depuis plusieurs changements de ce code : ouvrez-les avant de le changer encore.")
	// ErrCodeRequired refuses removing the code the computer requires
	// (RequireCode).
	ErrCodeRequired = errors.New("Un code administrateur est exigé sur cet ordinateur : il peut changer, pas disparaître.")
	// ErrClosed refuses the mode, and all that is reserved to it, while
	// the organisation allows no administration here (CloseWhen).
	ErrClosed = errors.New("L’administration de cet ordinateur est fermée par votre organisation.")
	// ErrAwaiting refuses them, and the choice of a code, while the MDM has
	// not confirmed the first code (ManagedWhen).
	ErrAwaiting = errors.New("L’administration de cet ordinateur s’ouvrira quand votre organisation aura reçu son code administrateur.")
)

type State struct {
	Protected, Open bool
	// CodeRequired: the computer requires a code (RequireCode) and
	// none is set; the reserved functions stay closed until one is.
	CodeRequired bool
	// Closed: the organisation allows no administration on this computer
	// (CloseWhen): the mode does not open, the code only helping a person
	// who forgot theirs.
	Closed bool
	// Awaiting: managed by an MDM that has not confirmed the first code yet
	// (ManagedWhen): the mode does not open, and no code is chosen here.
	Awaiting          bool
	Until, RetryAfter time.Time
}
type file struct {
	Version    int               `json:"version"`
	Generation uint64            `json:"generation,omitempty"`
	Key        *recoverykey.File `json:"key,omitempty"`
	Refused    int               `json:"refused,omitempty"`
	// Initial is the print of the initial administrator code of the
	// organization file (orgfile.AdministratorCodePrint), while no code is
	// set: the computer protected by it, the code recognised at its first
	// use, then protected as any (Key), the print forgotten.
	Initial []byte `json:"initial,omitempty"`
	// LegacyLockout and LegacyFormerLockout are what an earlier version
	// kept here of the authorization of the lockout of the TPM, now kept by
	// the TPM itself (ARCHITECTURE.md 12.10): read so that such a file still
	// opens, never used, gone at its next write.
	LegacyLockout       json.RawMessage `json:"lockout,omitempty"`
	LegacyFormerLockout json.RawMessage `json:"formerLockout,omitempty"`
	// LegacyKeys are the security keys of the administrator an earlier
	// version kept, no longer asked: read and gone as LegacyLockout.
	LegacyKeys json.RawMessage `json:"keys,omitempty"`
	// Pending is the change of the code waiting for the MDM, without a Key
	// the first code; CodeID the identifier of the one that gave the code of
	// now (rotation.go).
	Pending *pendingCode `json:"pending,omitempty"`
	CodeID  []byte       `json:"codeId,omitempty"`
	// Discarded tells that a next state was discarded and that the number
	// after this one is still to be passed (next.go).
	Discarded bool `json:"discarded,omitempty"`
	// Floors are what the other files of the security state reached
	// (floors.go).
	Floors map[string]uint64 `json:"floors,omitempty"`
}
type Admin struct {
	counted          bool
	path             string
	now              func() time.Time
	mu               sync.Mutex
	f                file
	duration         time.Duration
	opened           time.Time
	until, waitUntil time.Time
	sealer           recoverykey.Sealer
	blocked          bool
	counter          Counter
	generation       uint64 // last published generation, independent of replacement of a.f
	// floors are those of the file, written with any state of a.f; held
	// keeps, by group, those not raised yet, nil for none held back
	// (floors.go).
	floors map[string]uint64
	held   map[string]map[string]uint64
	// require tells whether the computer requires a code
	// (RequireCode); read outside mu, never under it.
	require atomic.Pointer[func() bool]
	// closed tells whether the organisation allows no administration here
	// (CloseWhen), read as require.
	closed atomic.Pointer[func() bool]
	// managed tells whether an MDM manages the computer (ManagedWhen), read
	// as require.
	managed atomic.Pointer[func() bool]
	// session names the person of the session in the audit lines
	// (Imputed).
	session atomic.Pointer[func() string]
}

// Open initializes an unprotected computer once. Missing or invalid state
// after initialization returns a closed Admin as well as the error, so other
// services can still run. The separate marker detects loss of this file, not
// rollback of the whole disk. A counted file requires OpenCounted.
func Open(path string, sealer ...recoverykey.Sealer) (*Admin, error) {
	return open(path, nil, sealer...)
}

// Counter is the independent security counter of the TPM. One store owns
// it exclusively. In particular it must never be the vault tries counter.
type Counter interface {
	Read() (uint64, error)
	Increment() (uint64, error)
}

var ErrRollback = errors.New("administrator: disk generation does not match the security counter")
var ErrUncounted = errors.New("administrator: existing state has no security generation")
var ErrCounterMissing = errors.New("administrator: counted state requires the security counter")

// OpenCounted binds a fresh installation to an unused security counter,
// or checks the existing binding before granting any authority. A missing
// file on a previously bound TPM is never treated as a fresh installation.
// The caller must establish the provenance of the installation and counter.
func OpenCounted(path string, c Counter, sealer recoverykey.Sealer) (*Admin, error) {
	if c == nil {
		return &Admin{blocked: true, now: time.Now, counted: true}, ErrUnavailable
	}
	return open(path, c, sealer)
}

// Keep the TPM requirement in both files. If the device and the main
// file disappear together, the marker still prevents a software fallback.
const countedMarker = "2-tpm\n"

// OpenWithoutTPM is for the ISO when the kernel sees no TPM 2.0.
// An added session does not use this installation marker check.
func OpenWithoutTPM(path string) (*Admin, error) {
	if needed, err := requiresCounter(path); needed || err != nil {
		a, _ := OpenCounted(path, nil, nil)
		if err != nil {
			return a, err
		}
		return a, errors.Join(ErrRollback, ErrCounterMissing)
	}
	return Open(path)
}

func requiresCounter(path string) (bool, error) {
	f, err := os.OpenFile(path+".initialized", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, errors.New("administrator: invalid initialization marker")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(countedMarker)+1)))
	if err != nil {
		return false, err
	}
	switch string(data) {
	case "2\n":
		return false, nil
	case countedMarker:
		return true, nil
	default:
		return false, errors.New("administrator: invalid initialization marker")
	}
}

func open(path string, c Counter, sealer ...recoverykey.Sealer) (*Admin, error) {
	a := &Admin{path: path, counter: c, counted: c != nil, now: time.Now, duration: maxDuration, f: file{Version: version}}
	if len(sealer) > 0 {
		a.sealer = sealer[0]
	}
	bad := func(err error) (*Admin, error) { a.blocked = true; return a, err }
	if c != nil {
		n, err := c.Read()
		if err != nil {
			return bad(err)
		}
		a.generation = n
	}
	f, err := readState(path)
	pending := false
	if c != nil {
		f, err, pending = a.resume(f, err)
	}
	if errors.Is(err, os.ErrNotExist) {
		if a.generation != 0 {
			return bad(ErrRollback)
		}
		if _, e := os.Lstat(path + ".initialized"); !errors.Is(e, os.ErrNotExist) {
			return bad(errors.New("administrator state missing after initialization"))
		}
		// A legacy recovery key must never turn into an unprotected computer.
		if _, e := os.Lstat(filepath.Join(filepath.Dir(path), "recovery-key.json")); !errors.Is(e, os.ErrNotExist) {
			return bad(errors.New("administrator protection must be recreated"))
		}
		// The first NV increment can start above one. Establish the base
		// before preparing the first transaction. A lost base is fail-closed.
		if c != nil {
			n, e := a.increment()
			if e != nil {
				return bad(e)
			}
			if n == 0 {
				return bad(ErrRollback)
			}
			a.generation = n
		}
		if err = a.save(); err != nil {
			return bad(err)
		}
	} else if err != nil {
		return bad(err)
	} else {
		a.f = f
	}
	if c == nil && a.f.Generation != 0 {
		a.counted = true
		return bad(errors.Join(ErrRollback, ErrCounterMissing))
	}
	if c != nil && a.f.Generation == 0 {
		return bad(errors.Join(ErrRollback, ErrUncounted))
	}
	if a.f.Generation != a.generation {
		return bad(ErrRollback)
	}
	a.floors = a.f.Floors
	if c != nil {
		if pending || a.f.Discarded {
			if err := a.discard(); err != nil {
				return bad(err)
			}
		}
		a.tidy()
	}
	// Write the marker only after the initial state has been committed.
	marker := "2\n"
	if c != nil {
		marker = countedMarker
	}
	if err := writeFile(path+".initialized", []byte(marker)); err != nil {
		return bad(err)
	}
	if a.f.Refused >= freeTries {
		a.waitUntil = a.now().Add(waitAfter(a.f.Refused))
	}
	return a, nil
}

// CheckState tells whether the state at path reads, its number not
// compared to the counter: for a return to the version of Atoll before
// (ARCHITECTURE.md 13.3). It opens nothing.
func CheckState(path string) error {
	_, err := readState(path)
	return err
}

// readState reads the state at path strictly: os.ErrNotExist without one.
func readState(path string) (file, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return file{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFile {
		return file{}, errors.New("administrator state must be a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(data) > maxFile {
		return file{}, errors.New("administrator state not readable")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var s file
	var tail any
	if d.Decode(&s) != nil || d.Decode(&tail) != io.EOF || s.Version != version || s.Refused < 0 || s.Refused > maxRefused || s.Key != nil && !s.Key.Valid() || s.Key == nil && len(s.Initial) == 0 && s.Refused != 0 ||
		len(s.Initial) != 0 && (s.Key != nil || !validInitial(s.Initial)) ||
		!validFloors(s.Floors) ||
		s.Pending != nil && (!s.Pending.valid() || len(s.Initial) != 0 || s.Key != nil && s.Key.Kind != s.Pending.Key.Kind) ||
		len(s.CodeID) != 0 && (s.Key == nil || len(s.CodeID) != orgfile.AdministratorCodeID) {
		return file{}, errors.New("administrator protection invalid or obsolete")
	}
	s.LegacyLockout, s.LegacyFormerLockout, s.LegacyKeys = nil, nil, nil
	return s, nil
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

// CheckGeneration is called on access, never by the status feed. The file
// was checked at startup and replaced by this process alone. A transient
// read error denies this request. A mismatch invalidates the loaded state.
func (a *Admin) CheckGeneration() error {
	if !a.counted {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	n, err := a.counter.Read()
	if err != nil {
		return ErrUnavailable
	}
	if n != a.generation {
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	return nil
}

func (a *Admin) State() State {
	required, closed, managed := a.required(), a.Closed(), a.isManaged()
	a.mu.Lock()
	defer a.mu.Unlock()
	if closed {
		// Allowed again, the mode does not come back open.
		a.until = time.Time{}
	}
	s := a.state()
	if closed {
		s.Open, s.Closed = false, true
		return s
	}
	if managed && !s.Protected {
		s.Open, s.Awaiting = false, true
		return s
	}
	// Without a code, a computer that requires one is not
	// open to all: closed until a code is set (ARCHITECTURE.md 12.10).
	if required && !s.Protected {
		s.Open, s.CodeRequired = false, true
	}
	return s
}

// RequireCode makes required tell whether the computer requires an
// administrator code (adminCodeRequired, ARCHITECTURE.md 12.10):
// then, without one, no reserved function is allowed, and the code set
// cannot be removed. required is called without the lock of a, so that
// it may take its own (that of the policies).
func (a *Admin) RequireCode(required func() bool) { a.require.Store(&required) }

func (a *Admin) required() bool {
	f := a.require.Load()
	return f != nil && (*f)()
}

// CloseWhen makes closed tell whether the organisation allows no
// administration on this computer (localAdministration of its MDM,
// ARCHITECTURE.md 12.10): the mode then stays closed, one open ends, and
// the code is neither set, changed nor removed here. closed is called
// without the lock of a, as for RequireCode.
func (a *Admin) CloseWhen(closed func() bool) { a.closed.Store(&closed) }

// ManagedWhen makes managed tell whether an MDM manages the computer
// (ARCHITECTURE.md 12.10, « Rotation du code sur un poste géré »): without a
// code, the mode then stays closed until the MDM confirms the first one
// (PrepareFirst), none being chosen here, and the code cannot be removed.
// managed is called without the lock of a, as for RequireCode.
func (a *Admin) ManagedWhen(managed func() bool) { a.managed.Store(&managed) }

func (a *Admin) isManaged() bool {
	f := a.managed.Load()
	return f != nil && (*f)()
}

// unset tells that no code is set, nor given by its print; with a.mu held.
func (a *Admin) unset() bool { return !a.blocked && a.f.Key == nil && len(a.f.Initial) == 0 }

// Refused tells why the code cannot become next here, empty to remove it,
// whatever the current one: nil when it may.
func (a *Admin) Refused(next string) error {
	closed, required, managed := a.Closed(), a.required(), a.isManaged()
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case closed:
		return ErrClosed
	case managed && a.unset():
		return ErrAwaiting
	case next == "" && a.f.Key != nil && (required || managed) && a.state().Open:
		return ErrCodeRequired
	}
	return nil
}

// Closed tells it now.
func (a *Admin) Closed() bool {
	f := a.closed.Load()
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
		mdmjournal.LogRepeated("admin-code-refused" + a.imputation() + " reason=wait")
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
			// Each one written: the wait between two bounds them.
			log.Print("admin-code-refused" + a.imputation() + " reason=wrong")
			return ErrWrong
		case errors.Is(err, tpmseal.ErrLockout):
			mdmjournal.LogRepeated("admin-code-refused" + a.imputation() + " reason=tpm-wait")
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

// Unlock opens the mode by code.
func (a *Admin) Unlock(code string) error {
	if a.Closed() {
		return ErrClosed
	}
	managed := a.isManaged()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if a.unset() {
		if managed {
			return ErrAwaiting
		}
		return nil
	}
	if err := a.verify(code); err != nil {
		return err
	}
	a.begin()
	a.audit("admin-mode-opened")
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
		code = Canonical(code)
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
	k, err := recoverykey.Create(Canonical(code), a.sealer)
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
	a.audit("admin-initial-code-used")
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
	// A first code drawn waits beside no other.
	a.f.Initial, a.f.Pending = bytes.Clone(print), nil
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
	code = Canonical(code)
	err := a.attempt(code, func() error { var e error; keys, e = a.f.Key.Keys(code, a.sealer); return e })
	if err != nil {
		return nil, err
	}
	// Its audit line is the caller's (Audit).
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

// SetCode is for initialization or removal on a computer without dependent
// vaults. Production changes go through ChangeCode with the dependency check.
func (a *Admin) SetCode(code string) error { return a.ChangeCode("", code, false) }

// ChangeCode is Change keeping every former recovery key.
func (a *Admin) ChangeCode(current, next string, hasVaults bool) error {
	return a.Change(current, next, hasVaults, nil, nil)
}

// Change sets, changes or removes the code. A change draws a new pair of
// recovery (recoverykey.Renew), keeping the former keys for which keep
// tells that something is sealed (nil: all); move, unless nil, is then
// told the public key of the new pair, the current code checked, before
// anything is written: an error from it leaves all as it was and is
// returned. It brings the authorization of the lockout of the TPM under
// the new code (ARCHITECTURE.md 12.10).
func (a *Admin) Change(current, next string, hasVaults bool, keep func(print string) bool, move func(public []byte) error) error {
	if err := a.Refused(next); err != nil {
		return err
	}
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
	current, next = Canonical(current), Canonical(next)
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
		kept := 0
		for _, print := range append(a.f.Key.FormerPrints(), recoverykey.Print(a.f.Key.Public)) {
			if keep == nil || keep(print) {
				kept++
			}
		}
		if kept > recoverykey.MaxFormer {
			return ErrTooManyFormer
		}
		var k recoverykey.File
		err := a.attempt(current, func() error { var e error; k, _, e = a.f.Key.Renew(current, next, a.sealer, keep); return e })
		if err != nil {
			return err
		}
		key = &k
		if move != nil {
			if err := move(k.Public); err != nil {
				return err
			}
		}
	}
	before := a.f
	// A change waiting for the MDM goes, the code changed otherwise
	// (rotation.go), and the code chosen here has no identifier.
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
	switch {
	case key != nil && before.Key != nil:
		a.audit("admin-code-changed")
	case key != nil:
		a.audit("admin-code-set")
	case before.Key != nil:
		a.audit("admin-code-removed")
	}
	return nil
}

// close closes the administration and the vaults until the next start; with
// a.mu held.
func (a *Admin) close() {
	a.blocked = true
	a.until = time.Time{}
}

func (a *Admin) save() (err error) {
	a.f.Floors = a.floors
	if a.counter != nil {
		// After a failed increment or rename the old state may no longer
		// be current. Never retry from memory or grant temporary access.
		defer func() {
			if err != nil {
				a.close()
			}
		}()
		if a.blocked || a.generation == ^uint64(0) {
			return ErrUnavailable
		}
		a.f.Generation = a.generation + 1
	}
	b, err := json.Marshal(a.f)
	if err != nil {
		return err
	}
	if len(b) > maxFile {
		return ErrUnavailable
	}
	if a.counter != nil {
		err = a.commit(b)
	} else {
		err = writeFile(a.path, b)
	}
	if err != nil {
		return err
	}
	a.generation = a.f.Generation
	return nil
}

// writeFile replaces path by b, for root alone, durable once it returns.
// Its temporary file is never read, even left by a cut.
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
	return syncDir(dir)
}
