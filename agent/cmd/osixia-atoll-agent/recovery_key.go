package main

import (
	"context"
	"crypto/hpke"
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

// errLockoutPending refuses a change of the code while the TPM may still
// hold the authorization of the lockout of the change before.
var errLockoutPending = errors.New("Le code administrateur ne peut pas changer pour le moment. Réessayez dans une heure ; si cela continue, contactez l’assistance.")

// settleLockout ends a change of the authorization of the lockout that a
// cut or a refusal of the TPM left halfway, key being the recovery key of
// now, given to the administrator code: the TPM asked to take the new one
// in place of the one of before (tpmLockout.pass).
func (k *adminRecovery) settleLockout(key hpke.PrivateKey) {
	k.lockoutMu.Lock()
	defer k.lockoutMu.Unlock()
	a := k.administrator
	if !a.LockoutPending() {
		return
	}
	switch {
	case k.lockout == nil:
		// Not our ISO: the TPM is not ours to change.
		if err := a.LockoutSettled(); err != nil {
			log.Printf("TPM lockout: %v", err)
		}
		return
	case !k.lockout.held():
		// Given neither: a new one drawn, the pending one forgotten.
		k.lockout.take(a)
		return
	}
	former, auth, err := a.PendingLockout(key)
	if err != nil {
		log.Printf("TPM lockout: %v", err)
		return
	}
	defer clear(former)
	defer clear(auth)
	if k.lockout.pass(former, auth) {
		if err := a.LockoutSettled(); err != nil {
			log.Printf("TPM lockout: %v", err)
		}
	}
}

// setCode sets, changes or removes the administrator code (ARCHITECTURE.md
// 12.10). A change draws a new pair of recovery, the former keys kept
// while something is sealed for them (designated), and a new authorization
// of the lockout, written before the TPM takes it in place of the one of
// before. A removal empties the lockout first, the current code checked by
// the administrator mechanism, which gives the authorization; what the
// removal would refuse is refused before. A cut, or a refusal, in between
// leaves the code with a lockout emptied, given a new authorization at
// once or at its next check.
func (k *adminRecovery) setCode(current, next string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	hasVaults := k.vaultsExist() || k.preparing > 0 || k.pending != nil && k.pending()
	a := k.administrator
	if a.State().Protected && a.LockoutPending() {
		if !a.State().Open {
			return admin.ErrNeedsOn
		}
		keys, err := a.RecoveryKeys(current)
		if err != nil {
			return err
		}
		k.settleLockout(keys.Current())
		if a.LockoutPending() {
			return errLockoutPending
		}
	}
	if next == "" && a.State().Protected && k.lockout.held() {
		switch {
		case !a.State().Open:
			return admin.ErrNeedsOn
		case hasVaults:
			return errRecoveryKept
		}
		auth, err := a.LockoutAuth(current)
		switch {
		case errors.Is(err, admin.ErrNoLockout):
			// Held by an authorization this computer does not keep: left
			// as it is, the code checked all the same.
			log.Printf("TPM lockout: held, its authorization not kept")
			if err := a.Check(current); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			err := k.lockout.remove(auth)
			clear(auth)
			if err != nil {
				return err
			}
		}
	}
	var keep func(string) bool
	if next != "" && a.RecoveryPublic() != nil {
		keep = k.designated(ctx)
	}
	k.lockoutMu.Lock()
	change, err := a.Change(current, next, hasVaults, keep)
	if err == nil && change.Auth != nil {
		switch {
		case k.lockout == nil:
			if err := a.LockoutSettled(); err != nil {
				log.Printf("TPM lockout: %v", err)
			}
		case k.lockout.held():
			if k.lockout.pass(change.Former, change.Auth) {
				if err := a.LockoutSettled(); err != nil {
					log.Printf("TPM lockout: %v", err)
				}
			}
		}
	}
	clear(change.Former)
	clear(change.Auth)
	k.lockoutMu.Unlock()
	if errors.Is(err, admin.ErrLockoutPending) {
		err = errLockoutPending
	}
	k.lockout.take(a)
	return err
}

// private gives the recovery keys to the administrator code, the one of
// now first, then the former ones still kept; it ends a change of the
// authorization of the lockout left halfway and clears the count of the
// wrong values of the TPM with the authorization it opens. The TPM
// waiting, the code is not checked, nor the wait ended, before it lets one
// more value be tried.
func (k *adminRecovery) private(code string) (recoverykey.Keys, error) {
	keys, err := k.administrator.RecoveryKeys(code)
	if err != nil {
		return nil, err
	}
	k.settleLockout(keys.Current())
	if k.lockout.counting() {
		if auth, err := k.administrator.LockoutWith(keys.Current()); err != nil {
			log.Printf("TPM lockout: %v", err)
		} else {
			if err := k.lockout.reset(auth); err != nil {
				log.Printf("TPM lockout: %v", err)
			}
			clear(auth)
		}
	}
	return keys, nil
}

// endWait clears the count of the wrong values of the TPM, and so its
// wait, by the administrator code (ARCHITECTURE.md 12.10). With k.mu held.
func (k *adminRecovery) endWait(code string) error {
	if !k.lockout.held() {
		return errLockoutNone
	}
	keys, err := k.administrator.RecoveryKeys(code)
	if err != nil {
		return err
	}
	k.settleLockout(keys.Current())
	auth, err := k.administrator.LockoutWith(keys.Current())
	if errors.Is(err, admin.ErrNoLockout) {
		log.Printf("TPM lockout: held, its authorization not kept")
		return errLockoutNotReset
	}
	if err != nil {
		return err
	}
	defer clear(auth)
	return k.lockout.reset(auth)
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
				k.lockout.take(k.administrator)
				switch {
				case k.lockout.counting():
					if err := k.endWait(code); err != nil {
						log.Printf("TPM lockout: %v", err)
					}
				case k.administrator.LockoutPending():
					// A change of the authorization left halfway.
					if keys, err := k.administrator.RecoveryKeys(code); err == nil {
						k.settleLockout(keys.Current())
					}
				}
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
