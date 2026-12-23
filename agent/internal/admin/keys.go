package admin

// The security keys of the administrator (ARCHITECTURE.md 12.10, « Clé de
// sécurité de l’administrateur »): when the configuration of the computer
// requires one (RequireKey), the administrator mode opens by the code then
// by one of the keys registered, under its own code and a touch, which the
// prover checks; until
// one is registered, the mode stays closed but for registering it. They
// are kept in the file of the administrator, under its generation: an old
// copy put back does not bring back a key removed.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"
)

// MaxKeys bounds the keys of the administrator.
const MaxKeys = 8

// maxCredential bounds the identifier of the credential of a key.
const maxCredential = 1024

var (
	// ErrKeyMissing: the computer requires a key and none is registered.
	ErrKeyMissing = errors.New("Une clé de sécurité est exigée sur cet ordinateur pour le mode administrateur : enregistrez-en une d’abord.")
	// ErrKeyKept refuses removing the last key the computer requires.
	ErrKeyKept     = errors.New("Une clé de sécurité est exigée sur cet ordinateur : ajoutez-en une autre avant de retirer celle-ci.")
	ErrTooManyKeys = fmt.Errorf("Cet ordinateur garde déjà %d clés de sécurité de l’administrateur : retirez-en une d’abord.", MaxKeys)
	ErrKeyKnown    = errors.New("Cette clé de sécurité est déjà enregistrée.")
	ErrNoCode      = errors.New("Choisissez d’abord un code administrateur.")
	ErrNoKey       = errors.New("Cette clé de sécurité n’est pas enregistrée.")
)

// SecurityKey is a key of the administrator: the credential made on it
// and its public key (PKIX, P-256), which check its signature; neither
// opens anything without the key.
type SecurityKey struct {
	Credential []byte `json:"credential"`
	Public     []byte `json:"public"`
	Added      int64  `json:"added"`
}

func (k SecurityKey) valid() bool {
	return len(k.Credential) > 0 && len(k.Credential) <= maxCredential && len(k.Public) > 0 && len(k.Public) <= 256 && k.Added > 0
}

// ID names a key for the interface, without its credential.
func (k SecurityKey) ID() string {
	h := sha256.Sum256(k.Credential)
	return hex.EncodeToString(h[:8])
}

// KeyInfo is what the interface learns of a key.
type KeyInfo struct {
	ID    string
	Added time.Time
	// Opened: it opened the mode still open.
	Opened bool
}

// Prover asks a key plugged in for its code (pin) and a touch, nil only
// for one of keys, which says it checked its code; it gives the
// identifier of that key (SecurityKey.ID), for the audit (audit.go).
type Prover func(ctx context.Context, pin string, keys []SecurityKey) (string, error)

// proveWait bounds the wait of the touch.
const proveWait = 60 * time.Second

// RequireKey makes required tell whether the computer requires a key
// (adminKeyRequired); prove checks it. required is called without the
// lock of a, as for RequireCode.
func (a *Admin) RequireKey(required func() bool, prove Prover) {
	a.requireKey.Store(&required)
	a.mu.Lock()
	a.prove = prove
	a.mu.Unlock()
}

func (a *Admin) keyRequired() bool {
	f := a.requireKey.Load()
	return f != nil && (*f)()
}

func validKeys(keys []SecurityKey) bool {
	if len(keys) > MaxKeys {
		return false
	}
	for i, k := range keys {
		if !k.valid() || slices.ContainsFunc(keys[:i], func(o SecurityKey) bool { return o.ID() == k.ID() }) {
			return false
		}
	}
	return true
}

func (a *Admin) keyInfos() []KeyInfo {
	var out []KeyInfo
	open := a.f.Key != nil && a.state().Open
	for _, k := range a.f.Keys {
		out = append(out, KeyInfo{ID: k.ID(), Added: time.Unix(k.Added, 0), Opened: open && k.ID() == a.openKey})
	}
	return out
}

// SecurityKeys are the keys registered, for a registration to refuse one
// of them. Called without the lock of a.
func (a *Admin) SecurityKeys() []SecurityKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.f.Keys)
}

// unlockWithKey opens the mode by code, then by a key under its code
// (pin) and a touch, the lock of a released while waiting for the key.
func (a *Admin) unlockWithKey(ctx context.Context, code, pin string) error {
	if len(a.f.Keys) == 0 {
		return ErrKeyMissing
	}
	if a.prove == nil {
		return ErrUnavailable
	}
	if err := a.verify(code); err != nil {
		return err
	}
	keys, prove := slices.Clone(a.f.Keys), a.prove
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, proveWait)
	id, err := prove(ctx, pin, keys)
	cancel()
	a.mu.Lock()
	if err != nil {
		return err
	}
	if a.blocked {
		return ErrUnavailable
	}
	a.begin()
	a.openKey = id
	a.audit("admin-mode-opened", id)
	return nil
}

// ProveKey asks, after the administrator code was checked for an action
// it allows outside the mode (recovering a vault, ending the wait of the
// TPM, letting a person in), one of the keys when the computer requires
// one, under the code of the key (pin) and a touch: by prove, or the
// prover of RequireKey when nil, each time with a challenge of its own. Nothing is asked when the computer
// requires none, nor in the mode open, the key proved at its opening;
// refused while none is registered. It gives the identifier of the key
// that served, that of the mode open included, for the audit; empty
// without. Called without the lock of a.
func (a *Admin) ProveKey(ctx context.Context, pin string, prove Prover) (string, error) {
	if !a.keyRequired() {
		return "", nil
	}
	a.mu.Lock()
	if a.blocked {
		a.mu.Unlock()
		return "", ErrUnavailable
	}
	if s := a.state(); s.Protected && s.Open && len(a.f.Keys) != 0 {
		id := a.openKey
		a.mu.Unlock()
		return id, nil
	}
	if len(a.f.Keys) == 0 {
		a.mu.Unlock()
		return "", ErrKeyMissing
	}
	if prove == nil {
		prove = a.prove
	}
	keys := slices.Clone(a.f.Keys)
	a.mu.Unlock()
	if prove == nil {
		return "", ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, proveWait)
	defer cancel()
	id, err := prove(ctx, pin, keys)
	if err != nil {
		return "", err
	}
	log.Print("administrator: security key proved beside the administrator code")
	return id, nil
}

// AddKey registers a key of the administrator, made by register (its code
// and a touch, outside the lock of a). In the administrator mode; or, the computer
// requiring a key and none registered, with the code, the mode then
// opened, as choosing the code required does.
func (a *Admin) AddKey(code string, register func() (SecurityKey, error)) error {
	required := a.keyRequired()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if a.f.Key == nil && len(a.f.Initial) == 0 {
		return ErrNoCode
	}
	if len(a.f.Keys) >= MaxKeys {
		return ErrTooManyKeys
	}
	byCode := false
	if !a.state().Open {
		if !required || len(a.f.Keys) != 0 {
			return ErrNeedsOn
		}
		if err := a.verify(code); err != nil {
			return err
		}
		byCode = true
	}
	a.mu.Unlock()
	k, err := register()
	a.mu.Lock()
	if err != nil {
		return err
	}
	if a.blocked || a.f.Key == nil {
		return ErrUnavailable
	}
	k.Added = a.now().Unix()
	if !k.valid() {
		return ErrUnavailable
	}
	if slices.ContainsFunc(a.f.Keys, func(o SecurityKey) bool { return o.ID() == k.ID() }) {
		return ErrKeyKnown
	}
	if len(a.f.Keys) >= MaxKeys {
		return ErrTooManyKeys
	}
	before := a.f.Keys
	a.f.Keys = append(slices.Clone(a.f.Keys), k)
	if err := a.save(); err != nil {
		a.f.Keys = before
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	if byCode {
		a.begin()
	}
	log.Print("admin-key-registered target=" + k.ID() + a.imputation(""))
	return nil
}

// RemoveKey forgets the key id, in the administrator mode; never the last
// one while the computer requires a key.
func (a *Admin) RemoveKey(id string) error {
	required := a.keyRequired()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if !a.state().Open || required && len(a.f.Keys) == 0 {
		return ErrNeedsOn
	}
	i := slices.IndexFunc(a.f.Keys, func(k SecurityKey) bool { return k.ID() == id })
	if i < 0 {
		return ErrNoKey
	}
	if required && len(a.f.Keys) == 1 {
		return ErrKeyKept
	}
	before := a.f.Keys
	a.f.Keys = slices.Delete(slices.Clone(a.f.Keys), i, i+1)
	if err := a.save(); err != nil {
		a.f.Keys = before
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	log.Print("admin-key-removed target=" + id + a.imputation(""))
	return nil
}
