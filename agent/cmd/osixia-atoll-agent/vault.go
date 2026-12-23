package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/fido2"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// vaultSocket is that of osixia-atoll-vault, reserved to root.
const vaultSocket = "/run/osixia-atoll-vault.sock"

// MaxSecret bounds the secret of a new vault, in bytes; its fewest
// characters are the policy's (policy.CodeRules, ARCHITECTURE.md 6.0.1).
const maxSecret = 256

// After vaultFreeTries wrong secrets, each try waits, doubling from
// vaultFirstWait up to vaultMaxWait; the right one resets it.
const (
	vaultFreeTries = 5
	vaultFirstWait = 30 * time.Second
	vaultMaxWait   = time.Hour
)

var (
	errVaultWrong     = errors.New("Ce code n’ouvre pas votre espace.")
	errVaultWrongCode = errors.New("Ce code de secours n’ouvre pas votre espace.")
	errVaultWait      = errors.New("Trop d’essais : réessayez un peu plus tard.")
	errVaultLong      = errors.New("Ce code est trop long.")
	errVaultBusy      = errors.New("Votre espace sert encore : fermez d’abord vos îlots.")
	errVaultExists    = errors.New("Votre espace existe déjà.")
	errVaultMissing   = errors.New("Votre espace n’existe pas encore.")
	errVaultNoRoom    = errors.New("Il n’y a plus assez de place sur cet ordinateur pour votre espace.")
	errVaultFailed    = errors.New("Votre espace n’a pas pu être préparé. Réessayez ; si cela continue, redémarrez l’ordinateur.")
	errVaultAvailable = errors.New("Les espaces protégés ne sont pas installés sur cet ordinateur.")
	errVaultCodeForm  = fmt.Errorf("Un code de secours a %d caractères, lettres et chiffres.", recoveryLength)
	errVaultCodeLost  = errors.New("Votre code de secours a changé : notez celui qui s’affiche maintenant.")
	errVaultOpen      = errors.New("Votre espace est déjà ouvert.")
	errVaultLocked    = errors.New("Ouvrez d’abord votre espace avec votre code de déverrouillage.")
)

// A recovery code: recoveryLength characters of recoveryAlphabet, those of
// Crockford's base 32, without the letters taken for figures (I, L, O)
// nor U; 5 bits each, 120 in all, slowed down by Argon2id and counted as
// the secrets (ARCHITECTURE.md 6.0.1).
const (
	recoveryAlphabet = secretcode.Alphabet
	recoveryLength   = secretcode.Length
)

// newRecoveryCode draws a recovery code; 256 is a multiple of 32, every
// character as likely.
func newRecoveryCode() (string, error) { return secretcode.New() }

// normalRecoveryCode reads a code as the person types it: small letters,
// spaces and dashes, and the letters taken for figures; false when it
// cannot be one.
func normalRecoveryCode(typed string) (string, bool) { return secretcode.Normalize(typed) }

// vaultMutex is a mutex whose wait can be given up (lockWithin), for the
// unlock not to wait behind a long operation on the vault.
type vaultMutex struct {
	once sync.Once
	held chan struct{}
}

func (m *vaultMutex) init() { m.once.Do(func() { m.held = make(chan struct{}, 1) }) }

func (m *vaultMutex) Lock() {
	m.init()
	m.held <- struct{}{}
}

func (m *vaultMutex) Unlock() {
	m.init()
	select {
	case <-m.held:
	default:
		panic("vault: unlock of an unlocked mutex")
	}
}

func (m *vaultMutex) TryLock() bool {
	m.init()
	select {
	case m.held <- struct{}{}:
		return true
	default:
		return false
	}
}

// lockWithin locks, or gives up when ctx ends.
func (m *vaultMutex) lockWithin(ctx context.Context) error {
	m.init()
	select {
	case m.held <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// vaults keeps, for the account of the session, the state of its vault and
// the wrong secrets: osixia-atoll-agent alone decides when to try. The state is
// read from the service at start and after each operation: only root
// changes it, through here.
type vaults struct {
	closing         atomic.Bool
	stopImageCopies func(context.Context, string) error
	// releaseSpace lets go of the space before the closing, for it not to
	// be busy; the function it returns follows it again after
	// (personalSpace.release).
	releaseSpace func(context.Context) func()
	change       *vaultChange
	imports      *pendingImports
	uid          uint32
	// bound, when set, is the account bound later (account_binding.go),
	// in place of uid.
	bound *boundAccount
	// person is the one of this start (persons.go), whose vault it is;
	// empty before one is chosen.
	person func() string
	call   func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error)
	// now, the clock of the computer, only tells the interface when a wait
	// ends; elapsed, the time since osixia-atoll-agent started that no
	// change of that clock moves, measures it (ARCHITECTURE.md 6.0.1,
	// « Essais »).
	now     func() time.Time
	elapsed func() time.Duration
	// policy is the one that applies to the person.
	policy func() policy.Policy

	mu        vaultMutex // one operation at a time
	known     bool
	available bool
	state     *vaultv1.Response
	refused   int
	// waitEnd is when, on elapsed, the next try may come; 0 for no wait.
	waitEnd time.Duration
	// tries keeps the wrong tries across the starts of osixia-atoll-agent, nil in
	// memory alone; triesOf is the person they were read for.
	tries   *triesStore
	triesOf string
	// pending is the recovery code of the vault to create, shown before
	// it is: the same until then, in this memory alone.
	pending string
	// newCode draws a recovery code; moved by tests.
	newCode func() (string, error)
	// recovery is the key of the administrator, nil without: with one, the
	// recovery key of a vault is drawn long and sealed for it, never shown.
	recovery *adminRecovery
	admin    *admin.Admin
	// pins keeps the keys sealed by the TPM of the vaults opened by a PIN
	// (vault_pin.go); nil without.
	pins *pinStore
	// keys keeps the credentials of the vaults opened by a security key
	// (vault_key.go), fido talks to the key, and holdKey takes the key
	// plugged in for one operation, from the USB VM: its hidraw node on the
	// computer, until release; nil without a USB VM.
	keys    *keyStore
	fido    fido2.Tool
	holdKey func() (path string, release func(), err error)
	// keyStart is the wait for a key of the administrator before the
	// opening (admin_key_start.go); nil without.
	keyStart *adminKeyStart
	// keyGestures are the gestures that ask that key (admin_key_session.go).
	keyGestures adminKeyGestures
	// keyDown tells whether what reads the keys does not run (keyReach.down).
	keyDown func() bool
	// keyPresence names the keys plugged in, each name new at each plug,
	// with a channel closed once they may have changed (keyReach.presence).
	keyPresence func() ([]string, <-chan struct{})
	// keysInIslets names the security keys an islet holds, which the
	// screen offers to use here (keyReach.inIslets); nil for none.
	keysInIslets func() []string
	// keyElsewhere tells that a security key is plugged in where the USB VM
	// does not reach it, with a channel closed once that may have changed
	// (keyReach.elsewhere); nil for never.
	keyElsewhere func() (bool, <-chan struct{})
	// probed is what CheckKey last read of the key probedID, probeFailed
	// when the key could not be taken, to take again; reading the key
	// being read, readDone closed once it is. With probeMu, never held
	// while waiting for v.mu.
	probeMu     sync.Mutex
	probed      *agentv1.SecurityKeyCheck
	probedID    string
	probeFailed bool
	reading     string
	readDone    chan struct{}
	// tpmWaiting: the last PIN tried met the TPM waiting after too many
	// wrong codes, which the administrator code ends (tpm_lockout.go).
	tpmWaiting bool
	// open is whether the vault is open, as the service last told: read
	// without v.mu, which an operation holds for seconds, by the network
	// bounds and the USB VM. False until known: closed by default.
	open atomic.Bool
	// last is the state State gave last, given while an operation runs.
	last atomic.Pointer[agentv1.VaultState]
	// suspendOn is the development option --vault-suspend: the vault
	// suspended while the computer is locked (vault_suspend.go).
	// suspended is whether it is, as the service last told, read without
	// v.mu; foundSuspended is told when the service says so.
	suspendOn      bool
	suspended      atomic.Bool
	foundSuspended func()
}

// Locked tells whether the vault is not open:
// osixia-atoll-agent then serves no islet (ARCHITECTURE.md 2.1), whatever the
// interface asks. Never waits for an operation.
func (v *vaults) Locked() bool {
	return !v.open.Load()
}

func newVaults(uid int, person func() string, applies func() policy.Policy) *vaults {
	started := time.Now()
	return &vaults{uid: uint32(uid), person: person, call: callVault, now: time.Now,
		elapsed: func() time.Duration { return time.Since(started) }, policy: applies, newCode: newRecoveryCode}
}

// callVault asks osixia-atoll-vault once.
func callVault(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", vaultSocket)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	} else {
		conn.SetDeadline(time.Now().Add(2 * time.Minute))
	}
	limit := 4*maxSecret + 64
	if r.Operation == vaultv1.Operation_OPERATION_MANAGED_RESTORE {
		limit = vault.MaxRestoreFrame
	}
	if err := frame.Write(conn, r, limit); err != nil {
		return nil, err
	}
	var response vaultv1.Response
	maxResponse := 64
	if r.Operation == vaultv1.Operation_OPERATION_MANAGED_BACKUP {
		maxResponse = agentipc.MaxSize
	}
	if err := frame.Read(conn, &response, maxResponse, nil); err != nil {
		return nil, err
	}
	return &response, nil
}

// refresh asks the service the state, once known only after an operation;
// with v.mu held.
func (v *vaults) refresh(ctx context.Context) {
	if v.known {
		return
	}
	response, err := v.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Uid: v.account(), Person: v.person()})
	if err != nil || response.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE || response.Open && !response.Exists {
		if err != nil {
			log.Print("vault: ", err)
		}
		v.unavailable()
		// Tried again at the next request: the service may come.
		return
	}
	v.known, v.available = true, true
	v.keep(response)
}

func (v *vaults) unavailable() {
	v.known, v.available, v.state = false, false, nil
	v.open.Store(false)
	v.last.Store(nil)
}

// Forget lets the state go, read again for the person chosen since.
func (v *vaults) Forget() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dropChange()
	v.known, v.state, v.pending = false, nil, ""
	v.refused, v.waitEnd, v.triesOf = 0, 0, ""
	v.open.Store(false)
	v.last.Store(nil)
}

// restore takes the wrong tries kept for the person, once for her: kept
// past vaultFreeTries, the next try waits its whole wait again, the clock
// of before never trusted to shorten it. With v.mu held.
func (v *vaults) restore() {
	person := v.person()
	if v.tries == nil || person == "" || v.triesOf == person {
		return
	}
	v.triesOf = person
	v.refused = v.tries.Refused(person)
	if v.refused >= vaultFreeTries {
		v.waitEnd = v.elapsed() + waitAfter(v.refused)
	}
}

// waitLeft is how long the next try waits, 0 for none: measured on
// elapsed, never on the clock of the computer. With v.mu held.
func (v *vaults) waitLeft() time.Duration {
	if v.waitEnd == 0 {
		return 0
	}
	return max(v.waitEnd-v.elapsed(), 0)
}

// waitAfter is how long the next try waits after refused wrong ones.
func waitAfter(refused int) time.Duration {
	return min(vaultFirstWait<<min(refused-vaultFreeTries, 10), vaultMaxWait)
}

// State is what the responses give. While an operation holds v.mu, for
// seconds or the touch of a security key, the state given last stands for
// it: every response gives the state, and none waits for the operation.
func (v *vaults) State(ctx context.Context) *agentv1.VaultState {
	if !v.mu.TryLock() {
		if last := v.last.Load(); last != nil {
			return proto.Clone(last).(*agentv1.VaultState)
		}
		v.mu.Lock()
	}
	defer v.mu.Unlock()
	s := v.stateLocked(ctx)
	v.last.Store(proto.Clone(s).(*agentv1.VaultState))
	return s
}

func (v *vaults) stateLocked(ctx context.Context) *agentv1.VaultState {
	v.refresh(ctx)
	v.restore()
	s := &agentv1.VaultState{Available: v.available}
	applied := v.policy()
	s.AdministratorRecovers = v.recovery != nil && v.recovery.Public() != nil
	// A new code is a PIN where the TPM keeps it, a long code otherwise,
	// each of the fewest characters of the policy; the interface is told
	// the lengths alone, never what the code is made into.
	pinMin, codeMin := applied.CodeRules()
	s.MinSecret = int32(codeMin)
	if v.pins.Has(v.person()) || v.pins.Available() {
		s.MinSecret = int32(pinMin)
	}
	s.MinKeyCode = int32(pinMin)
	s.KeyRequired = applied.SecurityKeyRequired()
	if s.KeyRequired {
		s.KeyRequiredBy = policy.SetBy(applied.Locked, "securityKey")
	}
	s.TpmWaiting = v.tpmWaiting
	s.KeyOffered = v.keyOffered()
	s.Key = v.keys.Has(v.person())
	if v.state != nil {
		s.Exists, s.Open = v.state.Exists, v.state.Exists && v.state.Open
	}
	if left := v.waitLeft(); left > 0 {
		// When it ends on the clock of the computer as it reads now,
		// rounded up: the interface never offers a try still refused.
		s.RetryAfter = v.now().Add(left + time.Second - 1).Unix()
	}
	return s
}

// do runs operation with secret and keeps the state it answers.
func (v *vaults) do(ctx context.Context, operation vaultv1.Operation, secret string) error {
	return v.send(ctx, &vaultv1.Request{Operation: operation, Secret: []byte(secret)})
}

// send asks the service r for the account and keeps the state it answers.
func (v *vaults) send(ctx context.Context, r *vaultv1.Request) error {
	switch r.Operation {
	case vaultv1.Operation_OPERATION_OPEN, vaultv1.Operation_OPERATION_CREATE, vaultv1.Operation_OPERATION_RECOVER, vaultv1.Operation_OPERATION_RESUME:
		// The first start not over, no vault is made nor opened
		// (tpm_held.go).
		if tpmHeld {
			return errTPMHeld
		}
		if v.admin != nil {
			if err := v.admin.CheckGeneration(); err != nil {
				return err
			}
		}
	}
	v.refresh(ctx)
	if !v.available {
		return errVaultAvailable
	}
	r.Uid, r.Person = v.account(), v.person()
	response, err := v.call(ctx, r)
	if err != nil {
		log.Print("vault: ", err)
		// The work may go on in the service: asked again next time.
		v.unavailable()
		return unanswered{errVaultFailed}
	}
	// An unreadable state is not evidence that a new vault can be made.
	if response == nil || !response.Exists && (response.Open || response.Outcome == vaultv1.Outcome_OUTCOME_FAILED) {
		v.unavailable()
		return errVaultFailed
	}
	v.keep(response)
	switch response.Outcome {
	case vaultv1.Outcome_OUTCOME_DONE:
		return nil
	case vaultv1.Outcome_OUTCOME_WRONG_SECRET:
		return errVaultWrong
	case vaultv1.Outcome_OUTCOME_BUSY:
		return errVaultBusy
	case vaultv1.Outcome_OUTCOME_EXISTS:
		return errVaultExists
	case vaultv1.Outcome_OUTCOME_MISSING:
		return errVaultMissing
	case vaultv1.Outcome_OUTCOME_NO_ROOM:
		return errVaultNoRoom
	}
	return errVaultFailed
}

// codeMode is what a code of unlocking is made into (ARCHITECTURE.md 6.0.1,
// « Forme du code de déverrouillage »).
type codeMode int

const (
	// modeLong: the code is the secret of the vault.
	modeLong codeMode = iota
	// modePIN: a key sealed by the TPM under the code (vault_pin.go).
	modePIN
	// modeKey: the value a security key computes under its code
	// (vault_key.go).
	modeKey
)

// newMode is the mode of a new code: the security key when the person
// asks for it, a PIN where the TPM keeps it, a long code otherwise. A key
// the policy imposes leaves it alone, and no new code where it cannot serve
// (ARCHITECTURE.md 6.0.1).
func (v *vaults) newMode(useKey, pin bool) (codeMode, error) {
	applied := v.policy()
	required := applied.SecurityKeyRequired()
	by := policy.SetBy(applied.Locked, "securityKey")
	switch {
	case required && !v.keyOffered():
		return modeLong, policy.Refused(errKeyRequiredHere, by, keyRequiredHereText(by))
	case required && !useKey:
		return modeLong, policy.Refused(errKeyRequired, by, keyRequiredText(by))
	case useKey && !v.keyOffered():
		return modeLong, errKeyNotOffered
	case useKey:
		return modeKey, nil
	case pin:
		return modePIN, nil
	}
	return modeLong, nil
}

// checkNew bounds a new code of the person in mode, of the fewest
// characters of the policy; that of a key is bounded where it is given to
// the key, one that has its own keeping it (newKeyPIN).
func (v *vaults) checkNew(code string, mode codeMode) error {
	pinMin, codeMin := v.policy().CodeRules()
	switch mode {
	case modeKey:
		return checkKeyPIN(code)
	case modePIN:
		if err := checkNewPIN(code); err != nil {
			return err
		}
		return checkLength(code, pinMin)
	}
	return checkNewSecret(code, codeMin)
}

// newKeyPIN bounds a code given to a security key, of the fewest
// characters of a PIN.
func (v *vaults) newKeyPIN(pin string) error {
	if utf8.RuneCountInString(pin) < v.minKeyCode() {
		return fmt.Errorf("Choisissez un code de %d caractères au moins pour votre clé de sécurité.", v.minKeyCode())
	}
	return nil
}

func (v *vaults) minKeyCode() int {
	pinMin, _ := v.policy().CodeRules()
	return pinMin
}

// checkLength refuses a new code of fewer than least characters.
func checkLength(code string, least int) error {
	if utf8.RuneCountInString(code) < least {
		return shortCode(least)
	}
	return nil
}

// errVaultShort is any new code shorter than the policy wants.
var errVaultShort = errors.New("code too short")

// shortCode says the fewest characters a new code of unlocking has.
type shortCode int

func (n shortCode) Error() string {
	return fmt.Sprintf("Choisissez un code de déverrouillage de %d caractères au moins.", int(n))
}

func (shortCode) Is(target error) bool { return target == errVaultShort }

// newSecret is what the vault gets for code, a new code of the person in
// mode: a key sealed under it by the TPM with a PIN, the value of the
// security key plugged in under its code, the code itself otherwise.
// finish keeps the key or the credential, or forgets it, once the vault
// answered err; the other modes are forgotten once it took it. With v.mu
// held.
func (v *vaults) newSecret(ctx context.Context, code string, mode codeMode) ([]byte, func(err error), error) {
	// Nothing sealed by a TPM the first start may still clear
	// (tpm_held.go).
	if tpmHeld {
		return nil, nil, errTPMHeld
	}
	person := v.person()
	forget := func(pins, keys bool) {
		if pins {
			if err := v.pins.Forget(person); err != nil {
				log.Printf("vault PIN: %v", err)
			}
		}
		if keys {
			if err := v.keys.Forget(person); err != nil {
				log.Printf("vault key: %v", err)
			}
		}
	}
	switch mode {
	case modeLong:
		return []byte(code), func(err error) {
			// Made again without a PIN nor a key: what was kept opens nothing.
			if err == nil {
				forget(true, true)
			}
		}, nil
	case modeKey:
		path, release, err := v.holdKey()
		if err != nil {
			return nil, nil, err
		}
		given, err := v.enrollKey(ctx, path, person, code)
		release()
		if err != nil {
			return nil, nil, err
		}
		return given, func(err error) {
			if err != nil {
				v.keys.Drop(person)
				return
			}
			if err := v.keys.Commit(person); err != nil {
				log.Printf("vault key: %v", err)
			}
			forget(true, false)
		}, nil
	}
	key, err := v.pins.Prepare(person, code)
	if err != nil {
		log.Printf("vault PIN: not sealed: %v", err)
		return nil, nil, errVaultFailed
	}
	return key, func(err error) {
		if err != nil {
			v.pins.Drop(person)
			return
		}
		if err := v.pins.Commit(person); err != nil {
			log.Printf("vault PIN: %v", err)
		}
		forget(false, true)
	}, nil
}

// checkNewSecret bounds a secret the person chooses, of least characters.
func checkNewSecret(secret string, least int) error {
	if !utf8.ValidString(secret) || len(secret) > maxSecret {
		return errVaultLong
	}
	return checkLength(secret, least)
}

// RecoveryCode is the code of the vault to create, drawn once.
func (v *vaults) RecoveryCode() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	// The administrator recovers the vault: nothing to note.
	if v.recovery != nil && v.recovery.Public() != nil {
		return "", nil
	}
	if v.pending == "" {
		code, err := v.newCode()
		if err != nil {
			return "", err
		}
		v.pending = code
	}
	return v.pending, nil
}

// Create makes the vault of the person with a new secret and the recovery
// code shown before; without one (osixia-atoll-agent started again meanwhile), a
// new one is drawn for the person to note first.
func (v *vaults) Create(ctx context.Context, secret string, useKey bool) error {
	// No vault made while the first start is not over (tpm_held.go).
	if tpmHeld {
		return errTPMHeld
	}
	mode, err := v.newMode(useKey, v.pins.Available())
	if err != nil {
		return err
	}
	if err := v.checkNew(secret, mode); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dropChange()
	if v.recovery != nil {
		v.recovery.mu.Lock()
		defer v.recovery.mu.Unlock()
	}
	if v.recovery != nil {
		if public := v.recovery.Public(); public != nil {
			key, token, err := sealedRecovery(public)
			if err != nil {
				return errVaultFailed
			}
			given, finish, err := v.newSecret(ctx, secret, mode)
			if err != nil {
				return err
			}
			err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE, Secret: given, Recovery: key, Token: token, TokenKey: recoverykey.Print(public)})
			finish(err)
			return err
		}
	}
	if v.pending == "" {
		if code, err := v.newCode(); err == nil {
			v.pending = code
		}
		return errVaultCodeLost
	}
	given, finish, err := v.newSecret(ctx, secret, mode)
	if err != nil {
		return err
	}
	err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE, Secret: given, Recovery: []byte(v.pending)})
	finish(err)
	if err == nil {
		v.pending = ""
	}
	return err
}

// sealedRecovery draws a recovery key, long, never shown, and seals it for
// the public key of the administrator.
func sealedRecovery(public []byte) (key, token []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, nil, err
	}
	key = []byte(hex.EncodeToString(raw))
	token, err = recoverykey.Seal(public, key)
	return key, token, err
}

// RecoverByAdministrator opens the vault by the key of the administrator,
// code being the administrator code, its tries counted by the mode; the
// person chooses secret, and a new recovery key, sealed again, replaces
// the one used.
func (v *vaults) RecoverByAdministrator(ctx context.Context, code, keyPIN, secret string, useKey bool) error {
	return v.recoverByAdministrator(ctx, code, keyPIN, secret, useKey, false)
}

// recoverByAdministrator is RecoverByAdministrator; whileLocked: the
// computer locked, the vault open is recovered as it stays (ARCHITECTURE.md
// 11.1.3).
func (v *vaults) recoverByAdministrator(ctx context.Context, code, keyPIN, secret string, useKey, whileLocked bool) (err error) {
	mode, err := v.newMode(useKey, v.pins.Available())
	if err != nil {
		return err
	}
	if err := v.checkNew(secret, mode); err != nil {
		return err
	}
	if v.recovery == nil || v.admin == nil {
		return errNoRecovery
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dropChange()
	v.recovery.mu.Lock()
	defer v.recovery.mu.Unlock()
	// The key of the administrator too, when the computer requires one
	// (ARCHITECTURE.md 12.10), under the lock of the vaults held.
	adminKey := false
	private, err := v.recovery.privateProved(ctx, code, keyPIN, func(ctx context.Context, pin string, keys []admin.SecurityKey) (string, error) {
		id, err := v.proveAdminKeyHeld(ctx, pin, keys)
		adminKey = err == nil
		return id, err
	})
	if err != nil {
		return err
	}
	if err := v.recoverable(ctx, whileLocked); err != nil {
		return err
	}
	r, err := v.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: v.account(), Person: v.person()})
	if err != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE || len(r.Token) == 0 {
		return errors.New("L’administrateur ne peut pas récupérer cet espace : utilisez son code de secours.")
	}
	former, err := private.Open(r.Token)
	if err != nil {
		return errVaultFailed
	}
	defer clear(former)
	// One key plugged in at a time: that of the administrator just served,
	// that of the person comes in its place.
	if adminKey && mode == modeKey {
		if err := v.waitPersonKey(ctx); err != nil {
			return err
		}
	}
	// Locked, the vault suspended is given its key back by the recovery
	// key before anything else (vault_suspend.go); what fails after
	// suspends it again.
	if whileLocked && v.resumes() {
		suspended, resumeErr := v.resumeBy(ctx, former, true)
		if resumeErr != nil {
			if errors.Is(resumeErr, errVaultWrong) {
				return errors.New("L’administrateur ne peut pas récupérer cet espace : utilisez son code de secours.")
			}
			return resumeErr
		}
		if suspended {
			defer func() {
				if err != nil {
					v.suspendAgain(ctx)
				}
			}()
		}
	}
	key, token, err := sealedRecovery(v.recovery.Public())
	if err != nil {
		return errVaultFailed
	}
	defer clear(key)
	given, finish, err := v.newSecret(ctx, secret, mode)
	if err != nil {
		return err
	}
	err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RECOVER, Recovery: former, NewSecret: given, NewRecovery: key, Token: token, TokenKey: recoverykey.Print(v.recovery.Public())})
	finish(err)
	if errors.Is(err, errVaultBusy) {
		return errVaultOpen
	}
	if err == nil {
		// Its token for the key of now: a former one may go.
		v.recovery.forgetLocked(ctx)
	}
	return err
}

// Recover opens the vault with a recovery code, counted as a wrong secret,
// then protects it by secret and a new code, which it gives once.
func (v *vaults) Recover(ctx context.Context, typed, secret string, useKey bool) (string, error) {
	return v.recover(ctx, typed, secret, useKey, false)
}

// recoverable tells whether the vault may be recovered: at the start, closed;
// whileLocked, the computer locked, also open, the recovery then changing
// its codes without closing it (ARCHITECTURE.md 11.1.3). With v.mu held.
func (v *vaults) recoverable(ctx context.Context, whileLocked bool) error {
	v.refresh(ctx)
	if !v.available {
		return errVaultAvailable
	}
	if v.state != nil && v.state.Open && !whileLocked {
		return errVaultOpen
	}
	return nil
}

// recover is Recover; whileLocked as recoverable.
func (v *vaults) recover(ctx context.Context, typed, secret string, useKey, whileLocked bool) (_ string, err error) {
	mode, err := v.newMode(useKey, v.pins.Available())
	if err != nil {
		return "", err
	}
	if err := v.checkNew(secret, mode); err != nil {
		return "", err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	ctx, cancel := checking(ctx)
	defer cancel()
	v.dropChange()
	v.restore()
	if v.waitLeft() > 0 {
		return "", v.waiting(useRecover)
	}
	// Not a code at all: told, not counted, nothing tried.
	code, ok := normalRecoveryCode(typed)
	if !ok {
		return "", errVaultCodeForm
	}
	if err := v.recoverable(ctx, whileLocked); err != nil {
		return "", err
	}
	try := v.attempt(useRecover)
	// Locked, the vault suspended is given its key back by the recovery
	// code before anything else (vault_suspend.go): a wrong code is
	// counted and gives nothing back; what fails after suspends it again.
	if whileLocked && v.resumes() {
		suspended, resumeErr := v.resumeBy(ctx, []byte(code), true)
		if resumeErr != nil {
			v.settle(try, resumeErr)
			if errors.Is(resumeErr, errVaultWrong) {
				return "", errVaultWrongCode
			}
			return "", resumeErr
		}
		// The code gave the key back: it is right, whatever follows.
		v.settle(try, nil)
		try = nil
		if suspended {
			defer func() {
				if err != nil {
					v.suspendAgain(ctx)
				}
			}()
		}
	}
	next, err := v.newCode()
	if err != nil {
		v.settle(try, err)
		return "", errVaultFailed
	}
	given, finish, err := v.newSecret(ctx, secret, mode)
	if err != nil {
		v.settle(try, err)
		return "", err
	}
	err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RECOVER, Recovery: []byte(code), NewSecret: given, NewRecovery: []byte(next)})
	finish(err)
	v.settle(try, err)
	switch {
	case errors.Is(err, errVaultWrong):
		return "", errVaultWrongCode
	case errors.Is(err, errVaultBusy):
		return "", errVaultOpen
	case err != nil:
		return "", err
	}
	return next, nil
}

// errVaultUnanswered marks a request the service may have run, its answer
// lost: a check of a secret then stays counted (vaults.settle).
var errVaultUnanswered = errors.New("vault: no answer")

// unanswered is shown, said to the person, for a request without answer.
type unanswered struct{ shown error }

func (e unanswered) Error() string   { return e.shown.Error() }
func (e unanswered) Unwrap() []error { return []error{e.shown, errVaultUnanswered} }

// vaultCheckTime bounds a check of a secret once begun: it runs to its end
// even when the client goes, for its outcome to be known (vaults.attempt).
const vaultCheckTime = 2 * time.Minute

// checking is the context of a check of a secret: ctx without its
// cancellation, the client cutting the connection leaving the service to
// answer, bounded by vaultCheckTime.
func checking(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), vaultCheckTime)
}

// vaultTry is a try of a secret or a code counted before it is checked.
type vaultTry struct {
	person  string
	refused int
	waitEnd time.Duration
	// use and by, for the audit journal (security_audit.go).
	use codeUse
	by  string
}

// codeBy is what checks the code typed for use: the recovery code, the
// security key, the PIN the TPM keeps, or the long code itself.
func (v *vaults) codeBy(person string, use codeUse) string {
	switch {
	case use == useRecover:
		return "recovery"
	case v.keys.Has(person):
		return "key"
	case v.pins.Has(person):
		return "pin"
	}
	return "code"
}

// waiting refuses a try made before its time, nothing checked: written in
// the audit journal, not counted. With v.mu held.
func (v *vaults) waiting(use codeUse) error {
	person := v.person()
	auditCode("vault-code", person, " use="+string(use)+" by="+v.codeBy(person, use), errVaultWait)
	return errVaultWait
}

// attempt counts a try as wrong before the secret is checked, in memory and
// in the tries kept (the counter of the TPM first), its wait included: a
// check cut before its outcome, by the client or the service, stays
// counted. settle ends it. With v.mu held.
func (v *vaults) attempt(use codeUse) *vaultTry {
	person := v.person()
	t := &vaultTry{person: person, refused: v.refused, waitEnd: v.waitEnd, use: use, by: v.codeBy(person, use)}
	v.refused = min(v.refused+1, maxRefused)
	if v.refused >= vaultFreeTries {
		v.waitEnd = v.elapsed() + waitAfter(v.refused)
	}
	if v.tries != nil {
		v.tries.Wrong(t.person)
	}
	return t
}

// settle ends the try t by the outcome of its check: right, the wrong
// tries are forgotten; wrong, or not known (the service did not answer,
// the check cut), it stays counted; otherwise, the secret not found wrong
// (no key plugged, vault busy, a failure the service answered…), it is
// given back. Its outcome is written in the audit journal. Settled
// already (nil), nothing. With v.mu held.
func (v *vaults) settle(t *vaultTry, err error) {
	if t == nil {
		return
	}
	auditCode("vault-code", t.person, " use="+string(t.use)+" by="+t.by, err)
	switch {
	case err == nil:
		v.refused, v.waitEnd = 0, 0
		if v.tries != nil {
			v.tries.Right(t.person)
		}
	case errors.Is(err, errVaultWrong), errors.Is(err, errVaultUnanswered),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
	default:
		v.refused, v.waitEnd = t.refused, t.waitEnd
		if v.tries != nil {
			v.tries.GiveBack(t.person)
		}
	}
}

// Open opens the vault with secret, counting the wrong ones.
func (v *vaults) Open(ctx context.Context, secret string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	ctx, cancel := checking(ctx)
	defer cancel()
	v.dropChange()
	v.restore()
	if v.waitLeft() > 0 {
		return v.waiting(useOpen)
	}
	person := v.person()
	// Counted before the check, settled by its outcome (attempt); a secret
	// no vault could have is a wrong one, counted as such.
	try := v.attempt(useOpen)
	if !utf8.ValidString(secret) || len(secret) > maxSecret {
		v.settle(try, errVaultWrong)
		return errVaultWrong
	}
	var err error
	switch {
	case v.keys.Has(person):
		err = v.openByKey(ctx, person, secret)
	case v.pins.Has(person):
		err = v.openByPIN(ctx, person, secret)
	default:
		err = v.do(ctx, vaultv1.Operation_OPERATION_OPEN, secret)
		if err == nil {
			v.reseal(ctx, []byte(secret))
		}
	}
	v.settle(try, err)
	return err
}

// openByPIN opens the vault of person by the keys her PIN unseals, hers
// then that of a change interrupted, which becomes hers. A PIN the TPM
// refuses is a wrong secret; one it takes whose keys the vault refuses is
// not hers to correct. The try is counted by the caller. With v.mu held.
func (v *vaults) openByPIN(ctx context.Context, person, pin string) error {
	keys, err := v.pins.Keys(person, pin)
	v.tpmWaiting = errors.Is(err, errVaultTPMWait)
	// A change from a long code interrupted before the vault took its key:
	// the code of before still opens it, and the key waiting is dropped.
	if !v.pins.HasKey(person) && (err != nil || len(keys) == 0) && !errors.Is(err, errVaultTPMWait) {
		err := v.do(ctx, vaultv1.Operation_OPERATION_OPEN, pin)
		if err == nil {
			v.pins.Drop(person)
			v.reseal(ctx, []byte(pin))
		}
		return err
	}
	if err != nil {
		return err
	}
	defer func() {
		for _, k := range keys {
			clear(k.secret)
		}
	}()
	for _, k := range keys {
		err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_OPEN, Secret: k.secret})
		if err == nil {
			if k.pending {
				if err := v.pins.Commit(person); err != nil {
					log.Printf("vault PIN: %v", err)
				}
			}
			v.reseal(ctx, k.secret)
			return nil
		}
		if !errors.Is(err, errVaultWrong) {
			return err
		}
	}
	return v.unsealedOpenNothing(person, len(keys))
}

// reseal makes the recovery lock of the vault just opened again when its
// token is not for the key of the administrator of now (ARCHITECTURE.md
// 6.0.1 and 6.3): a vault made before the code was set, a key made again;
// secret, just typed, puts the new recovery key in place. A failure keeps
// the vault open and is tried again at the next opening. With v.mu held.
func (v *vaults) reseal(ctx context.Context, secret []byte) {
	if v.recovery == nil {
		return
	}
	public := v.recovery.Public()
	if public == nil {
		return
	}
	r, err := v.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: v.account(), Person: v.person()})
	if err != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		log.Printf("vault: token not read: %v", err)
		return
	}
	if len(r.Token) > 0 && r.TokenKey == recoverykey.Print(public) {
		return
	}
	key, token, err := sealedRecovery(public)
	if err != nil {
		return
	}
	r, err = v.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RESEAL, Uid: v.account(), Person: v.person(), Secret: secret, NewRecovery: key, Token: token, TokenKey: recoverykey.Print(public)})
	if err != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		log.Printf("vault: recovery lock not made again: %v %v", err, r.GetOutcome())
		return
	}
	log.Printf("vault: recovery lock made again for the key of the administrator")
	// A former key of the administrator no vault is sealed for any more
	// goes (ARCHITECTURE.md 12.10).
	v.recovery.forget(ctx)
}

// Change replaces the secret of the open vault by secret, in the mode of
// useKey, once current is checked, the wrong ones counted as at the
// opening.
func (v *vaults) Change(ctx context.Context, current, secret string, useKey bool) error {
	person := v.person()
	hasPIN, hasKey := v.pins.Has(person), v.keys.Has(person)
	// A long code becomes a PIN once the TPM keeps it (ARCHITECTURE.md
	// 6.0.1).
	mode, err := v.newMode(useKey, hasPIN || v.pins.Available())
	if err != nil {
		return err
	}
	if err := v.checkNew(secret, mode); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	ctx, cancel := checking(ctx)
	defer cancel()
	v.dropChange()
	v.restore()
	if v.waitLeft() > 0 {
		return v.waiting(useChange)
	}
	if !utf8.ValidString(current) || len(current) > maxSecret {
		// Counted as a wrong one, as at the opening (attempt).
		v.settle(v.attempt(useChange), errVaultWrong)
		return errVaultWrong
	}
	// A PIN, or the code of the same key: a new key of the vault sealed
	// under the new PIN, or the code of the key changed, the vault open.
	if hasPIN && mode == modePIN || hasKey && mode == modeKey {
		v.refresh(ctx)
		if !v.available {
			return errVaultAvailable
		}
		if v.state == nil || !v.state.Open {
			return errVaultBusy
		}
		try := v.attempt(useChange)
		if hasKey {
			err = v.changeKeyPIN(ctx, person, current, secret)
		} else {
			err = v.changePIN(ctx, person, current, secret)
		}
		v.settle(try, err)
		return err
	}
	try := v.attempt(useChange)
	given, err := v.currentSecret(ctx, person, current, hasPIN, hasKey)
	if err != nil {
		v.settle(try, err)
		return err
	}
	defer clear(given)
	next, finish, err := v.newSecret(ctx, secret, mode)
	if err != nil {
		v.settle(try, err)
		return err
	}
	err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: given, NewSecret: next})
	finish(err)
	v.settle(try, err)
	return err
}

// currentSecret is the secret of the vault current gives: by the security
// key, by the keys the PIN unseals, or the code itself. With v.mu held.
func (v *vaults) currentSecret(ctx context.Context, person, current string, hasPIN, hasKey bool) ([]byte, error) {
	switch {
	case hasKey:
		if checkKeyPIN(current) != nil {
			return nil, errVaultWrong
		}
		path, release, err := v.holdKey()
		if err != nil {
			return nil, err
		}
		defer release()
		secrets, err := v.keySecrets(ctx, path, person, current)
		if err != nil {
			return nil, err
		}
		for _, s := range secrets[1:] {
			clear(s.secret)
		}
		return secrets[0].secret, nil
	case hasPIN:
		keys, err := v.pins.Keys(person, current)
		v.tpmWaiting = errors.Is(err, errVaultTPMWait)
		// A change from a long code interrupted: the code of before.
		if !v.pins.HasKey(person) && err != nil && !errors.Is(err, errVaultTPMWait) {
			return []byte(current), nil
		}
		if err != nil {
			return nil, err
		}
		for _, k := range keys[1:] {
			clear(k.secret)
		}
		return keys[0].secret, nil
	}
	return []byte(current), nil
}

// changeKeyPIN changes the code of the key of person from current to next,
// once the key gave the value of her vault under current: the plugged key
// is hers. With v.mu held.
func (v *vaults) changeKeyPIN(ctx context.Context, person, current, next string) error {
	if checkKeyPIN(current) != nil {
		return errVaultWrong
	}
	path, release, err := v.holdKey()
	if err != nil {
		return err
	}
	defer release()
	secrets, err := v.keySecrets(ctx, path, person, current)
	if err != nil {
		return err
	}
	for _, s := range secrets {
		clear(s.secret)
	}
	if err := v.newKeyPIN(next); err != nil {
		return err
	}
	if err := v.fido.ChangePIN(ctx, path, current, next); err != nil {
		return keyError(err, false)
	}
	return nil
}

// ResetTPM ends the wait of the TPM by the administrator code, and the key
// of the administrator under its code (keyPIN) when the computer requires
// one, for the person to try her PIN again: once the TPM lets that code be
// checked (recovery_key.go).
func (v *vaults) ResetTPM(ctx context.Context, code, keyPIN string) error {
	if v.recovery == nil {
		return errLockoutNone
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.recovery.mu.Lock()
	defer v.recovery.mu.Unlock()
	if err := v.recovery.endWait(ctx, code, keyPIN, v.proveAdminKeyHeld); err != nil {
		return err
	}
	v.tpmWaiting = false
	return nil
}

// Close releases the personal space before closing the vault.
func (v *vaults) Close(ctx context.Context) error {
	if v.releaseSpace != nil {
		defer v.releaseSpace(ctx)()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closing.Store(true)
	defer v.closing.Store(false)
	if v.stopImageCopies != nil {
		if err := v.stopImageCopies(ctx, v.person()); err != nil {
			return err
		}
	}
	v.dropChange()
	return v.do(ctx, vaultv1.Operation_OPERATION_CLOSE, "")
}

// withVault adds the vault of the person to the local API, call: its
// actions, and its state in every response. The secret never comes back.
// changed is told when Locked changes, by an action or the state first
// read, for the islets to be served again or no longer.
func withVault(call func(context.Context, *agentv1.Request) *agentv1.Response, v *vaults, changed func()) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		locked := v.Locked()
		defer func() {
			if v.Locked() != locked {
				changed()
			}
		}()
		var err error
		var code string
		var check *agentv1.SecurityKeyCheck
		var ticket string
		vaultAction := true
		switch r.Action {
		case agentv1.Action_ACTION_CHECK_SECURITY_KEY:
			check, err = v.CheckKey(ctx, r.SecurityKeySeen)
		case agentv1.Action_ACTION_VAULT_RECOVERY_CODE:
			code, err = v.RecoveryCode()
		case agentv1.Action_ACTION_RECOVER_VAULT:
			// By the administrator code, or by the recovery code.
			if r.AdminCurrentCode != "" {
				err = v.RecoverByAdministrator(ctx, r.AdminCurrentCode, adminKeyPIN(r), r.VaultSecret, r.VaultUseKey)
			} else {
				code, err = v.Recover(ctx, r.VaultRecovery, r.VaultSecret, r.VaultUseKey)
			}
		case agentv1.Action_ACTION_CREATE_VAULT:
			err = v.Create(ctx, r.VaultSecret, r.VaultUseKey)
		case agentv1.Action_ACTION_OPEN_VAULT:
			err = v.Open(ctx, r.VaultSecret)
		case agentv1.Action_ACTION_AUTHORIZE_VAULT_CHANGE:
			ticket, err = v.AuthorizeChange(ctx, r.VaultCurrentSecret)
		case agentv1.Action_ACTION_CANCEL_VAULT_CHANGE:
			v.CancelChange(r.VaultChangeTicket)
		case agentv1.Action_ACTION_CHANGE_VAULT_SECRET:
			if r.VaultChangeTicket != "" {
				err = v.FinishChange(ctx, r.VaultChangeTicket, r.VaultSecret, r.VaultUseKey)
			} else {
				err = v.Change(ctx, r.VaultCurrentSecret, r.VaultSecret, r.VaultUseKey)
			}
		case agentv1.Action_ACTION_CLOSE_VAULT:
			err = v.Close(ctx)
		case agentv1.Action_ACTION_RESET_TPM_LOCKOUT:
			err = v.ResetTPM(ctx, r.AdminCode, adminKeyPIN(r))
		default:
			vaultAction = false
		}
		r.VaultSecret, r.VaultRecovery, r.VaultCurrentSecret, r.AdminCurrentCode, r.VaultChangeTicket = "", "", "", "", ""
		if r.Action == agentv1.Action_ACTION_RESET_TPM_LOCKOUT {
			r.AdminCode = ""
		}
		var response *agentv1.Response
		if vaultAction {
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			response.VaultRecoveryCode = code
			response.SecurityKey = check
			response.VaultChangeTicket = ticket
			if err != nil {
				response.Error = err.Error()
			}
		} else {
			response = call(ctx, r)
		}
		response.Vault = v.State(ctx)
		if v.imports != nil {
			response.Vault.ImportPending = v.imports.Exists(v.person())
		}
		return response
	}
}

// lockedActions serve an islet, or keep one on the disk: refused while the
// vault is not open (vaults.Locked), whatever the
// interface asks. Its network is cut meanwhile (networkBound) and the USB
// VM gives it no device (usbvm.Manager.IsletsLocked). Reading, removing an
// islet, cancelling and the choices of the person still pass.
var lockedActions = map[agentv1.Action]bool{
	agentv1.Action_ACTION_SET_PORTAL_PAGES:       true,
	agentv1.Action_ACTION_SET_PUBLIC_MODE:        true,
	agentv1.Action_ACTION_SET_LEND_PREFERENCE:    true,
	agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP:  true,
	agentv1.Action_ACTION_CLEAN_ISLET_IMAGES:     true,
	agentv1.Action_ACTION_FORGET_GUEST_SERVICE:   true,
	agentv1.Action_ACTION_SET_ISLET_SPEAKERS:     true,
	agentv1.Action_ACTION_SET_ENERGY:             true,
	agentv1.Action_ACTION_CATALOG_TOKEN:          true,
	agentv1.Action_ACTION_COMPLETE_PERSON_IMPORT: true,
	agentv1.Action_ACTION_RESTORE_PERSON_DATA:    true,
	agentv1.Action_ACTION_ADD_ISLET:              true,
	agentv1.Action_ACTION_KEEP_ISLET_IMAGE:       true,
	agentv1.Action_ACTION_HOLD_ROOM:              true,
	agentv1.Action_ACTION_UPDATE_ISLET:           true,
	agentv1.Action_ACTION_DEFER_ISLET_UPDATES:    true,
	agentv1.Action_ACTION_DOWNLOAD_UPDATES_NOW:   true,
	agentv1.Action_ACTION_REVERT_ISLET:           true,
	agentv1.Action_ACTION_DROP_PREVIOUS_ISLET:    true,
	agentv1.Action_ACTION_COMMIT_ISLET_UPDATE:    true,
	agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET:  true,
	agentv1.Action_ACTION_COMPLETE_ISLET_RESET:   true,
	agentv1.Action_ACTION_USB_ATTACH:             true,
	agentv1.Action_ACTION_SEND_FILES:             true,
	agentv1.Action_ACTION_PREPARE_CLIPBOARD:      true,
	agentv1.Action_ACTION_SEND_CLIPBOARD:         true,
	agentv1.Action_ACTION_INSPECT_CLIPBOARD_URL:  true,
	agentv1.Action_ACTION_CONNECT_CLIPBOARD_URL:  true,
	agentv1.Action_ACTION_PREPARE_GUEST_UPDATE:   true,
	agentv1.Action_ACTION_RUN_GUEST_UPDATE:       true,
}

// withVaultLock refuses lockedActions while locked: the vault
// is not open, or the person was not let in (admissions.go); and
// the creation of a vault while unadmitted. Outermost but for the watch,
// the updates of the guests included.
func withVaultLock(call func(context.Context, *agentv1.Request) *agentv1.Response, locked, unadmitted func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		switch {
		case r.Action == agentv1.Action_ACTION_CREATE_VAULT && unadmitted():
			err = errAdmissionCode
		case lockedActions[r.Action] && unadmitted():
			err = errAdmissionCode
		case lockedActions[r.Action] && locked():
			err = errVaultLocked
		default:
			return call(ctx, r)
		}
		log.Printf("vault: %v refused, %v", r.Action, err)
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		response.Error = err.Error()
		return response
	}
}
