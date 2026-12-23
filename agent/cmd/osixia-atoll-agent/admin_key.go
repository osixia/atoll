package main

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/fido2"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The security key of the administrator (ARCHITECTURE.md 12.10, « Clé de
// sécurité de l’administrateur »): reached as the key of a vault, on the
// side that holds the USB (vault_key_reach.go), one operation on a key at
// a time (the lock of the vaults); osixia-atoll-agent checks its signature
// itself (fido2.Prove), never the interface.

var (
	errAdminKeyNotOffered = errors.New("Les clés de sécurité ne peuvent pas servir sur cet ordinateur.")
	errAdminKeyOther      = errors.New("Cette clé de sécurité n’est pas enregistrée pour l’administrateur.")
	errAdminKeyTouch      = errors.New("Touchez votre clé de sécurité quand elle clignote, puis réessayez.")
	errAdminKeyPIN        = errors.New("Tapez le code de votre clé de sécurité.")
	errAdminKeyFailed     = errors.New("Votre clé de sécurité n’a pas répondu comme prévu : réessayez.")
	errAdminKeyBlocked    = errors.New("Cette clé de sécurité est bloquée après trop de codes faux : utilisez une autre clé enregistrée pour l’administrateur.")
	errAdminKeyWrongPIN   = errors.New("Ce code n’est pas celui de cette clé de sécurité.")
	errAdminKeyUnfit      = errors.New("Cette clé de sécurité ne peut pas servir ici : utilisez-en une autre.")
)

// adminKeyTries is errAdminKeyWrongPIN when the key says how many codes it
// still takes.
func adminKeyTries(left int) error {
	if left == 1 {
		return errors.New("Ce code n’est pas celui de cette clé de sécurité. Encore un code faux et elle sera bloquée.")
	}
	return fmt.Errorf("Ce code n’est pas celui de cette clé de sécurité. Encore %d essais avant qu’elle se bloque.", left)
}

// keyRequiredBy tells whether the configuration of the computer in force,
// that of the MDM included, requires a security key of the administrator
// (adminKeyRequired), for admin.RequireKey.
func keyRequiredBy(policies *policystore.Store) func() bool {
	return func() bool { return policies.Computer().AdminKeyRequiredOn() }
}

// adminKeyOffered tells whether a security key can be reached here.
func (v *vaults) adminKeyOffered() bool {
	return v.holdKey != nil && v.fido.Run != nil && fido2Available()
}

// adminKeyError tells the administrator what the key said.
func adminKeyError(err error) error {
	switch {
	case errors.Is(err, fido2.ErrTouch):
		return errAdminKeyTouch
	case errors.Is(err, fido2.ErrOtherKey):
		return errAdminKeyOther
	case errors.Is(err, fido2.ErrUnsupported):
		return errAdminKeyUnfit
	case errors.Is(err, fido2.ErrNoPIN), errors.Is(err, fido2.ErrPINForm):
		return errAdminKeyPIN
	case errors.Is(err, fido2.ErrWrongPIN):
		return errAdminKeyWrongPIN
	case errors.Is(err, fido2.ErrReplug):
		return errKeyReplug
	case errors.Is(err, fido2.ErrBlocked):
		return errAdminKeyBlocked
	}
	log.Printf("administrator key: %v", err)
	return errAdminKeyFailed
}

// adminKeyPIN is the code of the key of the administrator that r carries,
// empty without, the key then refusing.
func adminKeyPIN(r *agentv1.Request) string { return r.GetAdminKeyCode() }

// refuseAdminKey asks no key: for a caller that must not wait for one, the
// mode it relies on closed meanwhile.
func refuseAdminKey(context.Context, string, []admin.SecurityKey) (string, error) {
	return "", admin.ErrNeedsOn
}

// adminKeyAsked refuses a proof that cannot begin: no key read here, or no
// code of the key yet. The administrator code was right for a proof to be
// asked: before the opening, their key is then waited for
// (admin_key_start.go).
func (v *vaults) adminKeyAsked(ctx context.Context, pin string) error {
	if !v.adminKeyOffered() {
		return errAdminKeyNotOffered
	}
	v.keyStart.ask()
	askedAdminKey(ctx, true)
	if fido2.CheckPIN(pin) != nil {
		return errAdminKeyPIN
	}
	return nil
}

// proveAdminKey asks the key plugged in for its code (pin) and a touch,
// nil only for one of keys, whose identifier it gives (admin.Prover),
// taking the lock of the vaults.
func (v *vaults) proveAdminKey(ctx context.Context, pin string, keys []admin.SecurityKey) (string, error) {
	if err := v.adminKeyAsked(ctx, pin); err != nil {
		return "", err
	}
	ctx, done := v.keyStart.during(ctx)
	defer done()
	ctx, end := v.keyGestures.during(ctx)
	defer end()
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.proveOneOf(ctx, pin, keys)
}

// proveAdminKeyHeld is proveAdminKey for a caller that holds the lock of
// the vaults: the recovery of a vault, the end of the wait of the TPM
// (vault.go).
func (v *vaults) proveAdminKeyHeld(ctx context.Context, pin string, keys []admin.SecurityKey) (string, error) {
	if err := v.adminKeyAsked(ctx, pin); err != nil {
		return "", err
	}
	ctx, done := v.keyStart.during(ctx)
	defer done()
	ctx, end := v.keyGestures.during(ctx)
	defer end()
	return v.proveOneOf(ctx, pin, keys)
}

// proveOneOf asks the key plugged in for one of keys, with v.mu held.
func (v *vaults) proveOneOf(ctx context.Context, pin string, keys []admin.SecurityKey) (string, error) {
	path, release, err := v.holdKey()
	if err != nil {
		return "", err
	}
	defer release()
	last := error(fido2.ErrOtherKey)
	// A key that does not have a credential says so without a touch.
	for _, k := range keys {
		err := v.fido.Prove(ctx, path, pin, k.Credential, k.Public)
		if err == nil {
			v.keyStart.proved()
			askedAdminKey(ctx, false)
			return k.ID(), nil
		}
		last = err
		if !errors.Is(err, fido2.ErrOtherKey) {
			break
		}
	}
	return "", v.adminKeyRefused(ctx, path, last)
}

// adminKeyRefused is adminKeyError, a wrong code told with the tries the
// key at path has left, when it says them.
func (v *vaults) adminKeyRefused(ctx context.Context, path string, err error) error {
	if errors.Is(err, fido2.ErrWrongPIN) {
		if left, ok := v.fido.Tries(ctx, path); ok {
			return adminKeyTries(left)
		}
	}
	return adminKeyError(err)
}

// registerAdminKey makes a credential of the administrator on the key
// plugged in, under its code (pin) and a touch: a key without a code gets
// pin, of the fewest characters a code given to the key of a vault takes
// (newKeyPIN), one that has its own keeps it. One of known, already
// registered, is refused before its code.
func (v *vaults) registerAdminKey(ctx context.Context, pin string, known []admin.SecurityKey) (admin.SecurityKey, error) {
	if !v.adminKeyOffered() {
		return admin.SecurityKey{}, errAdminKeyNotOffered
	}
	askedAdminKey(ctx, true)
	if checkKeyPIN(pin) != nil {
		return admin.SecurityKey{}, errKeyPINForm
	}
	ctx, end := v.keyGestures.during(ctx)
	defer end()
	v.mu.Lock()
	defer v.mu.Unlock()
	path, release, err := v.holdKey()
	if err != nil {
		return admin.SecurityKey{}, err
	}
	defer release()
	for _, k := range known {
		if v.fido.Holds(ctx, path, k.Credential) {
			return admin.SecurityKey{}, admin.ErrKeyKnown
		}
	}
	has, err := v.fido.HasPIN(ctx, path)
	if err != nil {
		return admin.SecurityKey{}, adminKeyError(err)
	}
	if !has {
		if err := v.newKeyPIN(pin); err != nil {
			return admin.SecurityKey{}, err
		}
		// What the screen learned of the key no longer holds.
		v.probeMu.Lock()
		v.probed = nil
		v.probeMu.Unlock()
		if err := v.fido.SetPIN(ctx, path, pin); err != nil {
			return admin.SecurityKey{}, adminKeyError(err)
		}
	}
	credential, public, err := v.fido.Register(ctx, path, pin)
	if errors.Is(err, fido2.ErrBlocked) {
		return admin.SecurityKey{}, errKeyBlockedNew
	}
	if err != nil {
		return admin.SecurityKey{}, v.adminKeyRefused(ctx, path, err)
	}
	return admin.SecurityKey{Credential: credential, Public: public}, nil
}
