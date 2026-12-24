package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/tpmseal"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
)

// The key of the administrator that opens the recovery lock of the vaults
// (ARCHITECTURE.md 6.0.1): made when the administrator code is set, its
// private key in the common protection of internal/admin. While vaults
// depend on it, the code may change, never go.

var (
	errRecoveryKept = admin.ErrRecoveryKept
	errNoRecovery   = admin.ErrNoRecovery
)

type adminRecovery struct {
	mu            sync.Mutex
	administrator *admin.Admin
	vaults        string
	pending       func() bool
	preparing     int
	// lockout is the lockout of the TPM, its authorization kept by the
	// administrator (tpm_lockout.go); nil but on our ISO.
	lockout *tpmLockout
	// lockoutMu keeps a change of the authorization of the lockout whole,
	// the TPM given it once: taken after mu, never before.
	lockoutMu sync.Mutex
	// token tells whether the vault of person has a recovery token and the
	// print of the key it is for (designated); tickets the prints of the
	// keys the data waiting is sealed for, false when one is not known.
	token   func(ctx context.Context, person string) (print string, has bool, err error)
	tickets func() (map[string]bool, bool)
	// mdmKey is the encryption key of the MDM that manages the computer,
	// nil without one: the administrator code then changes after each use
	// (used, ARCHITECTURE.md 12.10).
	mdmKey func() []byte
	// afterUse is told after each use of the code; nil for nothing.
	afterUse func()
	// beforeFirst is told before the MDM's confirmation puts the first code
	// in force: an error keeps the code waiting; nil for nothing.
	beforeFirst func() error
}

func newAdminRecovery(a *admin.Admin, vaults string) *adminRecovery {
	return &adminRecovery{administrator: a, vaults: vaults}
}

// theTPM returns nil only when the device is absent, never for an access error.
func theTPM() recoverykey.Sealer {
	const path = "/dev/tpmrm0"
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return tpmseal.TPM{Path: path}
}
func (k *adminRecovery) Public() []byte { return k.administrator.RecoveryPublic() }
func (k *adminRecovery) vaultsExist() bool {
	entries, err := os.ReadDir(k.vaults)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".luks") {
			return true
		}
	}
	return false
}

// designated tells, for the print of a recovery key, whether a vault of
// this computer or data waiting is sealed for it: the former keys kept
// after a change of the code (ARCHITECTURE.md 12.10). Read from the
// tokens of the vaults present and the tickets of the data waiting; any
// of them not read, or an import being prepared, keeps them all. With
// k.mu held.
func (k *adminRecovery) designated(ctx context.Context) func(string) bool {
	all := func(string) bool { return true }
	if k.preparing > 0 || k.token == nil {
		return all
	}
	used := map[string]bool{}
	entries, err := os.ReadDir(k.vaults)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("recovery key: vaults not read: %v", err)
		return all
	}
	for _, e := range entries {
		person, ok := strings.CutSuffix(e.Name(), ".luks")
		if !ok || !validPersonID(person) {
			continue
		}
		print, has, err := k.token(ctx, person)
		switch {
		case err != nil:
			log.Printf("recovery key: token of a vault not read: %v", err)
			return all
		case has && print == "":
			return all
		case has:
			used[print] = true
		}
	}
	if k.tickets != nil {
		prints, known := k.tickets()
		if !known {
			return all
		}
		for print := range prints {
			used[print] = true
		}
	}
	return func(print string) bool { return used[print] }
}

// vaultToken reads the recovery token of the vault of a person through v,
// for adminRecovery.token.
func vaultToken(v *vaults, people *persons) func(ctx context.Context, person string) (string, bool, error) {
	return func(ctx context.Context, person string) (string, bool, error) {
		uid := v.account()
		if account := people.Account(person); account >= personUIDFirst && account <= personUIDLast {
			uid = uint32(account)
		}
		r, err := v.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: uid, Person: person})
		switch {
		case err != nil:
			return "", false, err
		case r.Outcome == vaultv1.Outcome_OUTCOME_MISSING:
			return "", false, nil
		case r.Outcome != vaultv1.Outcome_OUTCOME_DONE:
			return "", false, fmt.Errorf("vault token: %v", r.Outcome)
		}
		return r.TokenKey, len(r.Token) > 0, nil
	}
}

// forget drops the former recovery keys no vault and no data waiting is
// sealed for any more: after a vault took the new recovery lock. Taking
// k.mu.
func (k *adminRecovery) forget(ctx context.Context) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.forgetLocked(ctx)
}

// forgetLocked is forget with k.mu held.
func (k *adminRecovery) forgetLocked(ctx context.Context) {
	if len(k.administrator.FormerPrints()) == 0 {
		return
	}
	if err := k.administrator.Forget(k.designated(ctx)); err != nil {
		log.Printf("recovery key: former key not forgotten: %v", err)
	}
}

// tidyLockout removes, at the start of osixia-atoll-agent, the indexes of
// the authorization of the lockout that a cut left to a code gone
// (tpmLockout.tidy): only when the administrator protection says which
// code is set, or that none is.
func (k *adminRecovery) tidyLockout() {
	if k.lockout == nil || tpmHeld {
		return
	}
	public := k.administrator.RecoveryPublic()
	if public == nil && k.administrator.State().Protected {
		return
	}
	k.lockoutMu.Lock()
	defer k.lockoutMu.Unlock()
	// The index of a code drawn, while the MDM has not confirmed it.
	var drawn []byte
	if r, ok := k.administrator.Rotation(); ok {
		drawn = r.Public
	}
	k.lockout.tidy(public, drawn)
}

// setCode sets, changes or removes the administrator code (ARCHITECTURE.md
// 12.10). A change draws a new pair of recovery, the former keys kept
// while something is sealed for them (designated), and brings the
// authorization of the lockout under the new code, a new value written in
// the TPM beside the one it holds before the file takes the new code, the
// TPM then given the new value (tpmLockout.prepare and finish). A removal
// empties the lockout first, the current code checked by the
// administrator mechanism; what the removal would refuse is refused
// before. A cut, or a refusal, in between leaves the code with a lockout
// emptied, given a new authorization at once or at its next check.
func (k *adminRecovery) setCode(current, next string) error {
	// Before the change waiting is dropped or the lockout emptied for it.
	if err := k.administrator.Refused(next); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	hasVaults := k.vaultsExist() || k.preparing > 0 || k.pending != nil && k.pending()
	a := k.administrator
	// A code drawn waiting for the MDM goes, the code changing otherwise,
	// the code of now checked first: its index frees the place of the
	// new one. On a computer managed by an MDM, the code set is then used
	// once (used below), and so drawn again. The first code, left waiting on
	// a computer no longer managed, has none of now to check.
	if _, waiting := a.Rotation(); waiting {
		if a.State().Protected {
			if err := a.Check(current); err != nil {
				return err
			}
		}
		k.lockoutMu.Lock()
		err := k.dropRotation()
		k.lockoutMu.Unlock()
		if err != nil {
			return err
		}
	}
	// checked is the code checked, which may set the lockout again.
	checked := ""
	if next == "" && a.State().Protected && k.lockout.held() {
		switch {
		case !a.State().Open:
			return admin.ErrNeedsOn
		case hasVaults:
			return errRecoveryKept
		}
		if err := a.Check(current); err != nil {
			return err
		}
		checked = current
		k.lockoutMu.Lock()
		err := k.lockout.remove(a.RecoveryPublic(), current)
		k.lockoutMu.Unlock()
		if err != nil {
			return err
		}
	}
	var keep func(string) bool
	if next != "" && a.RecoveryPublic() != nil {
		keep = k.designated(ctx)
	}
	k.lockoutMu.Lock()
	before := a.RecoveryPublic()
	var move *lockoutMove
	err := a.Change(current, next, hasVaults, keep, func(public []byte) error {
		var err error
		move, err = k.lockout.prepare(before, public, current, next)
		return err
	})
	if err == nil {
		k.lockout.finish(move, a.RecoveryPublic())
		checked = next
	}
	move.clear()
	if checked != "" {
		k.lockout.take(a.RecoveryPublic(), checked)
	}
	k.lockoutMu.Unlock()
	if err == nil && next != "" {
		k.used(next)
	}
	return err
}

// dropRotation forgets the code drawn waiting for the MDM and its index of
// the lockout, the code of now kept: with k.lockoutMu held.
func (k *adminRecovery) dropRotation() error {
	if err := k.administrator.DropRotation(); err != nil {
		return err
	}
	k.lockout.tidy(k.administrator.RecoveryPublic())
	return nil
}

// takeLockout gives a TPM whose lockout has none a new authorization under
// code, checked. A code drawn waiting for the MDM would not read it: it is
// dropped first, durably, and drawn again by used. A cut in between leaves
// the code of now alone, the authorization set at its next check; the other
// way round, the MDM could confirm a code that loses it. Not dropped,
// nothing is set. With k.lockoutMu held.
func (k *adminRecovery) takeLockout(code string) {
	if !k.lockout.free() {
		return
	}
	if err := k.dropRotation(); err != nil {
		log.Printf("administrator: code drawn not dropped, TPM lockout not set: %v", err)
		return
	}
	k.lockout.take(k.administrator.RecoveryPublic(), code)
}

// used follows a use of the administrator code, checked (ARCHITECTURE.md
// 12.10, « Rotation du code sur un poste géré »): on a computer managed by
// an MDM, a new code is drawn, sealed for the MDM, beside the code of now,
// which keeps opening all until the MDM confirms it keeps the new one
// (confirmCode); the authorization of the lockout of the TPM is copied
// under it (tpmLockout.bring). A change waiting is kept, unless it was
// sealed for another key of the MDM, or the computer is no longer
// managed: dropped then, and drawn again with an MDM. Without an MDM,
// nothing. A failure leaves the code of now alone, drawn again at the next
// use. Taking k.lockoutMu: never with it held.
func (k *adminRecovery) used(code string) {
	if k.afterUse != nil {
		defer k.afterUse()
	}
	k.lockoutMu.Lock()
	defer k.lockoutMu.Unlock()
	a := k.administrator
	var key []byte
	if k.mdmKey != nil {
		key = k.mdmKey()
	}
	print := sha256.Sum256(key)
	if r, waiting := a.Rotation(); waiting {
		if key != nil && bytes.Equal(r.For, print[:]) {
			return
		}
		if err := k.dropRotation(); err != nil {
			log.Printf("administrator: code drawn not dropped: %v", err)
			return
		}
	}
	if key == nil || !a.State().Protected {
		return
	}
	before := a.RecoveryPublic()
	_, err := a.PrepareRotation(code, key, func(public []byte, next string) error {
		return k.lockout.bring(before, public, code, next)
	})
	if err != nil {
		log.Printf("administrator: no code drawn after the use: %v", err)
	}
}

// confirmCode is the MDM confirming it keeps the code drawn of the change
// id: that code takes the place of the one of before, which opens nothing
// more, the index of the lockout of the code of before removed, the former
// recovery keys no longer designated forgotten. False for a change not
// waiting, nothing done. Called by the client of the MDM, from its answer
// alone, never by the local API. The first code takes the place of none
// (drawFirst); its lockout of the TPM is given an authorization at its first
// check, which alone brings the code (takeLockout).
func (k *adminRecovery) confirmCode(ctx context.Context, id []byte) (bool, error) {
	// Before k.mu: the admissions take it after their own lock.
	if r, waiting := k.administrator.Rotation(); waiting && bytes.Equal(r.ID, id) && k.beforeFirst != nil && !k.administrator.State().Protected {
		if err := k.beforeFirst(); err != nil {
			return false, err
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lockoutMu.Lock()
	done, err := k.administrator.ConfirmRotation(id)
	if done {
		k.lockout.tidy(k.administrator.RecoveryPublic())
	}
	k.lockoutMu.Unlock()
	if done {
		k.forgetLocked(ctx)
	}
	return done, err
}

// drawFirst draws the first code of a computer an MDM manages and that has
// none (ARCHITECTURE.md 12.10, « Rotation du code sur un poste géré »), again
// for another key of the MDM. A failure is tried again at the next exchange,
// the administration closed until then.
func (k *adminRecovery) drawFirst() {
	if k.mdmKey == nil || k.administrator.State().Protected {
		return
	}
	key := k.mdmKey()
	if key == nil {
		return
	}
	k.lockoutMu.Lock()
	defer k.lockoutMu.Unlock()
	if _, err := k.administrator.PrepareFirst(key); err != nil {
		log.Printf("administrator: first code not drawn: %v", err)
	}
}

// codeToSend is the code drawn waiting for the MDM, the first one drawn now
// if it was not, as its client sends it at each exchange until the MDM
// confirms it; nil without.
func (k *adminRecovery) codeToSend() *mdmreportv1.AdministratorCodeChange {
	k.drawFirst()
	r, ok := k.administrator.Rotation()
	if !ok {
		return nil
	}
	return &mdmreportv1.AdministratorCodeChange{Id: r.ID, Sealed: r.Sealed}
}

// private gives the recovery keys to the administrator code, the one of
// now first, then the former ones still kept, for the data of another
// person exported or taken back: refused while the organisation allows no
// administration here (admin.CloseWhen).
func (k *adminRecovery) private(code string) (recoverykey.Keys, error) {
	if k.administrator.Closed() {
		return nil, admin.ErrClosed
	}
	return k.recovering(code)
}

// recovering is private for the recovery of the vault of a person who
// forgot their code, and for it alone: allowed with the administration
// closed too, for the person to be helped at a distance (ARCHITECTURE.md
// 12.10). It clears the count of the wrong values of the TPM with the
// authorization of its lockout, read by the code. The TPM waiting, the
// code is not checked, nor the wait ended, before it lets one more value
// be tried.
func (k *adminRecovery) recovering(code string) (recoverykey.Keys, error) {
	keys, err := k.administrator.RecoveryKeys(code)
	if err != nil {
		return nil, err
	}
	k.administrator.Audit("admin-recovery-authorized")
	defer k.used(code)
	if k.lockout.counting() {
		k.lockoutMu.Lock()
		if auth, err := k.lockout.open(k.administrator.RecoveryPublic(), code); err != nil {
			log.Printf("TPM lockout: %v", err)
		} else {
			if err := k.lockout.reset(auth); err != nil {
				log.Printf("TPM lockout: %v", err)
			}
			clear(auth)
		}
		k.lockoutMu.Unlock()
	}
	return keys, nil
}

// forbidClear forbids the clear of the TPM by the authorization of its
// lockout, read by the administrator code, when the TPM holds it and
// does not forbid it yet: a ban that failed when the authorization was
// set (tpmLockout.take). With k.mu held.
func (k *adminRecovery) forbidClear(code string) {
	if k.lockout == nil || !k.lockout.held() {
		return
	}
	if forbidden, err := k.lockout.tpm.ClearForbidden(); err != nil || forbidden {
		return
	}
	if err := k.administrator.Check(code); err != nil {
		log.Printf("TPM lockout: %v", err)
		return
	}
	k.lockoutMu.Lock()
	defer k.lockoutMu.Unlock()
	auth, err := k.lockout.open(k.administrator.RecoveryPublic(), code)
	if err != nil {
		// errLockoutNotKept: held by an authorization this computer does
		// not keep, the ban left to it.
		log.Printf("TPM lockout: %v", err)
		return
	}
	defer clear(auth)
	k.lockout.forbidClear(auth)
}

// endWait clears the count of the wrong values of the TPM, and so its
// wait, by the administrator code (ARCHITECTURE.md 12.10): with the
// administration closed too, for a person to be helped. With k.mu held.
func (k *adminRecovery) endWait(code string) error {
	if !k.lockout.held() {
		return errLockoutNone
	}
	if k.administrator.RecoveryPublic() == nil && !k.administrator.State().Protected {
		return errNoRecovery
	}
	if err := k.administrator.Check(code); err != nil {
		return err
	}
	// After the lock of the lockout, released first.
	defer k.used(code)
	k.lockoutMu.Lock()
	defer k.lockoutMu.Unlock()
	auth, err := k.lockout.open(k.administrator.RecoveryPublic(), code)
	switch {
	case errors.Is(err, errLockoutNotKept):
		log.Printf("TPM lockout: held, its authorization not kept")
		return errLockoutNotReset
	case errors.Is(err, tpmseal.ErrLockout):
		return admin.ErrTPMWait
	case err != nil:
		log.Printf("TPM lockout: not read: %v", err)
		return errLockoutNotReset
	}
	defer clear(auth)
	if err := k.lockout.reset(auth); err != nil {
		return err
	}
	k.administrator.Audit("admin-tpm-unlocked")
	return nil
}

// withRecoveryKey sets the administrator code with its key of recovery
// (ACTION_SET_ADMIN_CODE), around withAdmin, which gives the state of the
// mode in the response.
func withRecoveryKey(call func(context.Context, *agentv1.Request) *agentv1.Response, k *adminRecovery) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		// The mode opened: a lockout of the TPM without authorization gets
		// one, and wrong values it counts are cleared by the code
		// (ARCHITECTURE.md 12.10).
		if r.Action == agentv1.Action_ACTION_ADMIN_UNLOCK {
			code := r.AdminCode
			response := call(ctx, r)
			if response.GetError() == "" && k.administrator.State().Open && k.administrator.State().Protected {
				k.mu.Lock()
				k.lockoutMu.Lock()
				k.takeLockout(code)
				k.lockoutMu.Unlock()
				if k.lockout.counting() {
					if err := k.endWait(code); err != nil {
						log.Printf("TPM lockout: %v", err)
					}
				}
				// A ban of the clear that failed when the authorization was
				// set (tpm_lockout.go).
				k.forbidClear(code)
				// The code used: drawn again with an MDM.
				k.used(code)
				k.mu.Unlock()
			}
			return response
		}
		if r.Action != agentv1.Action_ACTION_SET_ADMIN_CODE {
			return call(ctx, r)
		}
		err := k.setCode(r.AdminCurrentCode, r.AdminCode)
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

// Retain the recovery identity while an import prepares its encrypted
// ticket, without keeping the code-change mutex locked during disk I/O.
func (k *adminRecovery) retainImport() func() {
	k.mu.Lock()
	k.preparing++
	k.mu.Unlock()
	return func() { k.mu.Lock(); k.preparing--; k.mu.Unlock() }
}
