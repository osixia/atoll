package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"github.com/osixia/atoll/contracts/strictjson"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Admissions: on a computer that asks it, a person starts only once let in
// (ARCHITECTURE.md 6.0.1, « Création du coffre par la personne, sur
// autorisation »): by the code of the administrator typed at their first
// start, or by an activation code drawn for them before. Until then,
// osixia-atoll-agent serves none of their islets nor makes their vault, whatever
// the interface asks. A computer without code of the administrator asks
// nothing of a person without an activation code: anyone who turns it on
// first is its person, as on a new one. The activation codes are drawn
// here, in the administrator mode, or given by their print: by an export
// (transfer_activation.go) or by the MDM at the enrollment of the computer
// (enrollment.go); one waited for is asked, code of the administrator or
// not.

var (
	errAdmissionCode  = errors.New("Tapez votre code d’activation, ou le code administrateur.")
	errAdmissionWrong = errors.New("Ce n’est ni le code d’activation ni le code administrateur.")
)

// admissionVersion is that of the file; a file of another is refused.
const admissionVersion = 1

// admissionFile is kept by osixia-atoll-agent alone, reserved to root: who was let
// in and the print of the activation code waiting for each person. Keyed
// by the person (persons.go). The wrong activation codes are kept beside
// it, in activationTriesFile.
type admissionFile struct {
	Version int                        `json:"version"`
	People  map[string]*admissionEntry `json:"people,omitempty"`
	// Refused and WaitUntil, of a file written when it kept the wrong
	// activation codes, are read for it to open, never trusted nor
	// written again.
	Refused   int   `json:"refused,omitempty"`
	WaitUntil int64 `json:"waitUntil,omitempty"`
}

// activationTriesFile keeps the wrong activation codes of each person,
// beside the admissions, as the wrong secrets are (tries.go, ARCHITECTURE.md
// 6.0.1, « Essais »), without the counter of the TPM, which counts those of
// the secrets alone. Those of the administrator code are its own
// (admin.Admin).
const activationTriesFile = "activation-tries.json"

type admissionEntry struct {
	Admitted bool `json:"admitted,omitempty"`
	// Code is the SHA-256 of the activation code, read as normalRecoveryCode
	// reads it: 120 bits drawn at random, no slow print needed.
	Code []byte `json:"code,omitempty"`
}

type admissions struct {
	pendingExists      func(string) bool
	pendingConfirm     func(string)
	pendingRelock      func(string)
	pendingNeeds       func(string) bool
	pendingUnlock      func(string, string) error
	pendingAdminUnlock func(ctx context.Context, person, code, keyPIN string) error
	pendingCode        func(string, string) (string, error)
	path               string
	// person is the one of this start, empty before one is chosen.
	person func() string
	// protected tells whether the computer has a code of the
	// administrator; checkAdmin checks one, counting its refusals.
	protected  func() bool
	checkAdmin func(code string) error
	// checkAdminKey asks, after the administrator code, the key of the
	// administrator under its code (pin) when the computer requires one
	// (admin.ProveKey, ARCHITECTURE.md 12.10), and gives its identifier,
	// empty without; called without mu, a touch taking up to a minute;
	// nil asks none. adminUsed is told the code and that key once a
	// person is let in by them: the audit, and the code drawn again with
	// an MDM (adminRecovery.used); nil for nothing.
	checkAdminKey func(ctx context.Context, pin string) (string, error)
	adminUsed     func(code, key string)
	// now, the clock of the computer, only tells the interface when a wait
	// ends; elapsed, the time since osixia-atoll-agent started that no
	// change of that clock moves, measures it.
	now     func() time.Time
	elapsed func() time.Duration
	newCode func() (string, error)

	mu sync.Mutex
	f  admissionFile
	// tries are the wrong activation codes of each person, kept;
	// waits, read once for a person since osixia-atoll-agent started,
	// when (on elapsed) her next try may come: a wait kept past a restart
	// starts again whole, the clock of before never trusted to shorten it.
	tries *triesStore
	waits map[string]time.Duration
	// admitted are the people let in, read without mu by the network
	// bounds and the USB VM; written whole at each change.
	admitted atomic.Pointer[map[string]bool]
	// awaiting are the people not let in whose activation code is waited
	// for, read as admitted: one given by the MDM is asked even on a
	// computer without code of the administrator.
	awaiting atomic.Pointer[map[string]bool]
}

// publish makes admitted what the file says; with a.mu held, or before a
// is shared.
func (a *admissions) publish() {
	m, w := map[string]bool{}, map[string]bool{}
	for id, e := range a.f.People {
		if e != nil && e.Admitted {
			m[id] = true
		} else if e != nil && len(e.Code) != 0 {
			w[id] = true
		}
	}
	a.admitted.Store(&m)
	a.awaiting.Store(&w)
}

// awaitsCode tells whether person waits for her activation code, without
// lock.
func (a *admissions) awaitsCode(person string) bool {
	m := a.awaiting.Load()
	return person != "" && m != nil && (*m)[person]
}

// isAdmitted tells whether person was let in, without lock.
func (a *admissions) isAdmitted(person string) bool {
	m := a.admitted.Load()
	return person != "" && m != nil && (*m)[person]
}

// openAdmissions reads the file at path, for person, the one open.
func openAdmissions(path string, person func() string, protected func() bool, checkAdmin func(string) error) (*admissions, error) {
	started := time.Now()
	a := &admissions{path: path, person: person, protected: protected, checkAdmin: checkAdmin, now: time.Now,
		elapsed: func() time.Duration { return time.Since(started) }, newCode: newRecoveryCode,
		tries: openTries(filepath.Join(filepath.Dir(path), activationTriesFile), nil), waits: map[string]time.Duration{}}
	data, err := readSmall(path, 64<<10)
	switch {
	case errors.Is(err, os.ErrNotExist):
		a.f = admissionFile{Version: admissionVersion}
	case err != nil:
		return nil, err
	default:
		if err := strictjson.Unmarshal(data, &a.f); err != nil || a.f.Version != admissionVersion || a.f.Refused < 0 {
			return nil, errors.New("admissions: invalid file")
		}
		a.f.Refused, a.f.WaitUntil = 0, 0
		for _, e := range a.f.People {
			if e == nil || len(e.Code) != 0 && len(e.Code) != sha256.Size {
				return nil, errors.New("admissions: invalid file")
			}
		}
	}
	a.publish()
	return a, nil
}

// entry is that of the person open, made if missing; with a.mu held, or
// before a is shared.
func (a *admissions) entry() *admissionEntry { return a.entryOf(a.person()) }

// entryOf is that of person, made if missing; with a.mu held.
func (a *admissions) entryOf(person string) *admissionEntry {
	if a.f.People == nil {
		a.f.People = map[string]*admissionEntry{}
	}
	if a.f.People[person] == nil {
		a.f.People[person] = &admissionEntry{}
	}
	return a.f.People[person]
}

func (a *admissions) save() error {
	data, err := json.Marshal(a.f)
	if err != nil {
		return err
	}
	return writeAtomic(a.path, data)
}

// Required tells whether the person open still has to be let in:
// the computer asks it and they were not. Never waits.
func (a *admissions) Required() bool {
	// No one chosen yet: no one to serve.
	person := a.person()
	return person == "" || a.pendingNeeds != nil && a.pendingNeeds(person) || !a.isAdmitted(person) && (a.protected() || a.awaitsCode(person))
}

// State is what the responses give.
func (a *admissions) State() *agentv1.Admission {
	a.mu.Lock()
	defer a.mu.Unlock()
	pending := a.pendingExists != nil && a.pendingExists(a.person())
	needs := a.pendingNeeds != nil && a.pendingNeeds(a.person())
	s := &agentv1.Admission{Required: a.protected() || pending || a.awaitsCode(a.person()), Admitted: a.isAdmitted(a.person()) && !needs}
	if a.person() != "" {
		s.CodePending = len(a.entry().Code) != 0
	}
	if left := a.waitLeft(a.person()); left > 0 {
		// When it ends on the clock of the computer as it reads now,
		// rounded up: the interface never offers a try still refused.
		s.RetryAfter = a.now().Add(left + time.Second - 1).Unix()
	}
	return s
}

// waitLeft is how long the next activation code of person waits, 0 for
// none: her wrong ones kept read once since osixia-atoll-agent started,
// their wait starting then whole. With a.mu held.
func (a *admissions) waitLeft(person string) time.Duration {
	if person == "" {
		return 0
	}
	until, ok := a.waits[person]
	if !ok {
		if refused := a.tries.Refused(person); refused >= vaultFreeTries {
			until = a.elapsed() + waitAfter(refused)
		}
		a.waits[person] = until
	}
	return max(until-a.elapsed(), 0)
}

// wrongCode counts a wrong activation code of person, kept before her
// wait is set. With a.mu held.
func (a *admissions) wrongCode(person string) {
	a.waitLeft(person)
	a.tries.Wrong(person)
	if refused := a.tries.Refused(person); refused >= vaultFreeTries {
		a.waits[person] = a.elapsed() + waitAfter(refused)
	}
}

// rightCode forgets the wrong activation codes of person. With a.mu held.
func (a *admissions) rightCode(person string) {
	a.tries.Right(person)
	a.waits[person] = 0
}

// Admit lets the person in: without code when the computer asks none, else
// with their activation code, used up, or the code of the administrator.
// A typed text that has the form of an activation code is tried as one,
// counted as the wrong secrets; any other as the administrator code, which
// counts its own.
func (a *admissions) Admit(code string) error {
	return a.AdmitWithKey(context.Background(), code, "")
}

// AdmitWithKey is Admit, keyPIN the code of the key of the administrator
// that goes with their code, when the computer requires one.
func (a *admissions) AdmitWithKey(ctx context.Context, code, keyPIN string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	person := a.person()
	if person == "" {
		return errPersonUnknown
	}
	e := a.entry()
	// The key asked without mu, the state served meanwhile: what the person
	// waited for is read again after.
	unlocked := func(ask func() error) error {
		a.mu.Unlock()
		err := ask()
		a.mu.Lock()
		if err != nil {
			return err
		}
		if a.person() != person {
			return errPersonUnknown
		}
		e = a.entry()
		return nil
	}
	needs := a.pendingNeeds != nil && a.pendingNeeds(a.person())
	if e.Admitted && !needs {
		return nil
	}
	// byAdmin: let in by the administrator code, adminKey the key of the
	// administrator that served.
	byAdmin, adminKey := false, ""
	if a.protected() || needs || len(e.Code) != 0 {
		if code == "" {
			return errAdmissionCode
		}
		if activation, ok := normalRecoveryCode(code); ok {
			if a.waitLeft(a.person()) > 0 {
				auditCode("activation-code", a.person(), "", errVaultWait)
				return errVaultWait
			}
			print := sha256.Sum256([]byte(activation))
			bad := len(e.Code) == 0 || subtle.ConstantTimeCompare(print[:], e.Code) != 1
			if needs && a.pendingUnlock != nil {
				err := a.pendingUnlock(a.person(), code)
				if err != nil && !errors.Is(err, errAdmissionWrong) {
					auditCode("activation-code", a.person(), "", err)
					return err
				}
				bad = err != nil
			}
			if bad {
				a.wrongCode(a.person())
				auditCode("activation-code", a.person(), "", errAdmissionWrong)
				return errAdmissionWrong
			}
			a.rightCode(a.person())
			auditCode("activation-code", a.person(), "", nil)
		} else if needs && a.pendingAdminUnlock != nil {
			if err := unlocked(func() error { return a.pendingAdminUnlock(ctx, person, code, keyPIN) }); err != nil {
				return err
			}
		} else if err := a.checkAdmin(code); err != nil {
			return errAdmissionWrong
		} else {
			byAdmin = true
			if a.checkAdminKey != nil {
				if err := unlocked(func() (err error) { adminKey, err = a.checkAdminKey(ctx, keyPIN); return err }); err != nil {
					return err
				}
				// Data to take back came meanwhile: they have their own code.
				if a.pendingNeeds != nil && a.pendingNeeds(person) {
					return errAdmissionCode
				}
			}
		}
	}
	e.Admitted = true
	if a.pendingExists == nil || !a.pendingExists(a.person()) {
		e.Code = nil
	}
	if err := a.save(); err != nil {
		e.Admitted = false
		if needs && a.pendingRelock != nil {
			a.pendingRelock(a.person())
		}
		return err
	}
	a.publish()
	if needs && a.pendingConfirm != nil {
		a.pendingConfirm(a.person())
	}
	if byAdmin && a.adminUsed != nil {
		a.adminUsed(code, adminKey)
	}
	return nil
}

// NewCodeFor draws an activation code for person, « Plus tard » when an
// administrator adds them: given to them, typed at their first start; never
// for a person already let in, who has her unlocking code.
func (a *admissions) NewCodeFor(person string) (string, error) {
	code, err := a.newCode()
	if err != nil {
		return "", err
	}
	print := sha256.Sum256([]byte(code))
	if err := a.setActivation(person, print[:], true); err != nil {
		return "", err
	}
	return code, nil
}

// SetActivation waits for code, an activation code given before, for
// person (transfer_repair.go).
func (a *admissions) SetActivation(person, code string) error {
	normalized, ok := normalRecoveryCode(code)
	if !ok {
		return errAdmissionWrong
	}
	print := sha256.Sum256([]byte(normalized))
	return a.setActivation(person, print[:], false)
}

// SetActivationPrint waits for the activation code of person whose print
// is given: that of an export for an organisation file
// (transfer_activation.go), its code never known here.
func (a *admissions) SetActivationPrint(person string, print []byte) error {
	return a.setActivation(person, print, false)
}

// setActivation waits for the activation code of person whose print is
// given, in place of the one before: she is no longer let in until it is
// typed (Admit). fresh refuses a person already let in.
func (a *admissions) setActivation(person string, print []byte, fresh bool) error {
	if !validPersonID(person) || len(print) != sha256.Size {
		return errPersonUnknown
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.f.People[person]; fresh && e != nil && e.Admitted {
		return errors.New("Cette personne a déjà commencé sur cet ordinateur.")
	}
	e := a.entryOf(person)
	old := *e
	e.Code, e.Admitted = slices.Clone(print), false
	if err := a.save(); err != nil {
		*e = old
		return err
	}
	a.publish()
	return nil
}

// Grant lets person in without code: « Commencer maintenant », the
// administrator who added them having typed theirs (persons.StartNext).
func (a *admissions) Grant(person string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entryOf(person)
	if e.Admitted {
		return nil
	}
	e.Admitted, e.Code = true, nil
	if err := a.save(); err != nil {
		e.Admitted = false
		return err
	}
	a.publish()
	return nil
}

// withAdmissions adds the admissions to the local API, call: their actions,
// their state in every response. allowed tells whether the administrator
// mode is open; changed is told when Required changes, for the islets to be
// served or no longer. The codes never come back.
func withAdmissions(call func(context.Context, *agentv1.Request) *agentv1.Response, a *admissions, allowed func() bool, changed func()) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		required := a.Required()
		defer func() {
			if a.Required() != required {
				changed()
			}
		}()
		var response *agentv1.Response
		var err error
		switch r.Action {
		case agentv1.Action_ACTION_ADMIT:
			err = a.AdmitWithKey(ctx, r.AdmissionCode, adminKeyPIN(r))
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		case agentv1.Action_ACTION_NEW_ACTIVATION_CODE:
			var code string
			switch {
			case !allowed():
				err = errReserved
			case a.pendingExists != nil && a.pendingExists(r.PersonId) && a.pendingCode != nil:
				code, err = a.pendingCode(r.PersonId, r.AdminCode)
				if err == nil {
					err = a.SetActivation(r.PersonId, code)
				}
			default:
				code, err = a.NewCodeFor(r.PersonId)
			}
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			response.ActivationCode = code
		default:
			r.AdmissionCode = ""
			response = call(ctx, r)
		}
		if err != nil {
			response.Error = err.Error()
		}
		response.Admission = a.State()
		return response
	}
}

func (a *admissions) Forget(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.f.People[id]
	delete(a.f.People, id)
	if err := a.save(); err != nil {
		a.f.People[id] = old
		return err
	}
	a.publish()
	// Her wrong activation codes with her: her ID is never used again.
	delete(a.waits, id)
	return a.tries.Forget(id)
}
