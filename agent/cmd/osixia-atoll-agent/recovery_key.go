package main

import (
	"context"
	"crypto/hpke"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/tpmseal"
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
	// lockout is the authorization of the lockout of the TPM, drawn from
	// the administrator code (tpm_lockout.go); nil but on our ISO.
	lockout *tpmLockout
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
func (k *adminRecovery) setCode(current, next string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	// The lockout of the TPM follows the code: changed with it, the current
	// one checked first, a wrong value blocking the lockout for its
	// recovery time; put back if the code does not change after all.
	hasVaults := k.vaultsExist() || k.preparing > 0 || k.pending != nil && k.pending()
	held := k.administrator.State().Protected && k.lockout.held()
	if held {
		// What ChangeCode would refuse is refused before the TPM changes:
		// the lockout is never emptied while vaults may rely on it.
		switch {
		case !k.administrator.State().Open:
			return admin.ErrNeedsOn
		case next == "" && hasVaults:
			return errRecoveryKept
		case len(next) > admin.MaxCode:
			return admin.ErrLong
		case next != "" && (!utf8.ValidString(next) || utf8.RuneCountInString(next) < admin.MinCode):
			return admin.ErrShort
		}
		if err := k.administrator.Check(current); err != nil {
			return err
		}
		if err := k.lockout.change(current, next); err != nil {
			return err
		}
	}
	err := k.administrator.ChangeCode(current, next, hasVaults)
	switch {
	case err != nil && held:
		if err := k.lockout.change(next, current); err != nil {
			log.Printf("TPM lockout: not put back after the code refused: %v", err)
		}
	case err == nil && !held:
		k.lockout.take(next)
	}
	return err
}
func (k *adminRecovery) private(code string) (hpke.PrivateKey, error) {
	key, err := k.administrator.RecoveryPrivate(code)
	if errors.Is(err, admin.ErrTPMWait) && k.endWait(code) {
		key, err = k.administrator.RecoveryPrivate(code)
	}
	return key, err
}

// endWait ends the wait of the TPM by code, when it waits and its lockout
// is held: true once ended. With k.mu held.
func (k *adminRecovery) endWait(code string) bool {
	if !k.lockout.held() || !k.lockout.waiting() {
		return false
	}
	if err := k.lockout.reset(code); err != nil {
		log.Printf("TPM lockout: %v", err)
		return false
	}
	return true
}

// withRecoveryKey sets the administrator code with its key of recovery
// (ACTION_SET_ADMIN_CODE), around withAdmin, which gives the state of the
// mode in the response.
func withRecoveryKey(call func(context.Context, *agentv1.Request) *agentv1.Response, k *adminRecovery) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		// A code set before osixia-atoll-agent drew the lockout of the TPM from it
		// takes it at its next opening of the mode.
		if r.Action == agentv1.Action_ACTION_ADMIN_UNLOCK {
			code := r.AdminCode
			// The TPM waiting after too many wrong codes: the administrator
			// code ends the wait, then opens the mode (ARCHITECTURE.md 12.10).
			if k.administrator.State().Protected {
				k.mu.Lock()
				k.endWait(code)
				k.mu.Unlock()
			}
			response := call(ctx, r)
			if response.GetError() == "" && k.administrator.State().Open {
				k.mu.Lock()
				k.lockout.take(code)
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
