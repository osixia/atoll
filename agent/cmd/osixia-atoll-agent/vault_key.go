package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/fido2"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// The code of unlocking as the code of a security key (ARCHITECTURE.md
// 6.0.1, « Forme du code de déverrouillage »): the vault of a person opens
// by the value the key computes for it (hmac-secret), under the code of the
// key and a touch, never by what she types. osixia-atoll-agent keeps, for each
// person, the credential made on her key and the salt asked; neither opens
// anything without the key, its code and a touch. The key reaches the
// computer through the USB VM (usbvm.Manager.OpenSecurityKey), the tools of
// fido2-tools talk to it (internal/fido2).

// keyCredential is what the key needs to give back the value of a vault.
type keyCredential struct {
	Credential []byte `json:"credential"`
	Salt       []byte `json:"salt"`
}

func (c *keyCredential) valid() bool {
	return c != nil && len(c.Credential) > 0 && len(c.Credential) <= 1024 && len(c.Salt) == fido2.SaltSize
}

// keyEntry is what is kept of the vault of a person that opens by a security
// key, or is about to (codeEntry).
type keyEntry = codeEntry[keyCredential]

type keyFile struct {
	Version int                 `json:"version"`
	People  map[string]keyEntry `json:"people"`
}

const (
	keyVersion = 1
	maxKeyFile = 1 << 20
)

var (
	errKeyWrongPIN    = errors.New("Ce code n’est pas celui de votre clé de sécurité.")
	errKeyReplug      = errors.New("Après plusieurs codes faux, votre clé de sécurité doit être rebranchée : retirez-la, rebranchez-la, puis réessayez.")
	errKeyBlocked     = errors.New("Votre clé de sécurité est bloquée après trop de codes faux : utilisez « Code oublié ? ».")
	errKeyBlockedNew  = errors.New("Cette clé de sécurité est bloquée après trop de codes faux : elle ne peut plus servir.")
	errKeyTouch       = errors.New("Touchez votre clé de sécurité quand elle clignote, puis réessayez.")
	errKeyOther       = errors.New("Cette clé de sécurité n’est pas celle de votre espace.")
	errKeyUnsupported = errors.New("Cette clé de sécurité ne peut pas protéger votre espace.")
	errKeyPINForm     = errors.New("Le code de votre clé de sécurité a de 4 à 63 caractères.")
	errKeyNotOffered  = errors.New("Les clés de sécurité ne peuvent pas servir sur cet ordinateur.")
	// errKeyDown: the USB VM does not run, tried again meanwhile.
	errKeyDown = errors.New("Les périphériques USB ne peuvent pas être lus pour le moment, l’ordinateur réessaie. Si cela dure, redémarrez-le.")
	// The words of the devices of the sockets the computer keeps
	// (protection.tsx, UnprotectedItem).
	errKeyElsewhere = errors.New("Votre clé de sécurité est branchée sur une prise que cet ordinateur ne permet pas de protéger. Branchez-la sur une autre prise.")
	// The policy imposes the security key (ARCHITECTURE.md 6.0.1).
	errKeyRequired     = errors.New(keyRequiredText(policy.SetByAdministrator))
	errKeyRequiredHere = errors.New(keyRequiredHereText(policy.SetByAdministrator))
)

func keyRequiredText(by string) string {
	return "Une clé de sécurité est exigée " + by + " pour protéger votre espace."
}

func keyRequiredHereText(by string) string {
	return keyRequiredText(by) + " Cet ordinateur ne peut pas l’utiliser. Contactez l’administrateur."
}

// keyStore keeps the credentials of the vaults, in a file of root alone;
// broken as pinStore.
type keyStore struct {
	path   string
	mu     sync.Mutex
	f      keyFile
	broken bool
}

// openKeys reads the credentials kept in path.
func openKeys(path string) *keyStore {
	k := &keyStore{path: path, f: keyFile{Version: keyVersion, People: map[string]keyEntry{}}}
	opened, err := os.Open(path)
	var data []byte
	if err == nil {
		data, err = io.ReadAll(io.LimitReader(opened, maxKeyFile+1))
		opened.Close()
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return k
	case err != nil || len(data) > maxKeyFile:
		log.Printf("vault key: %s not read, the key of nobody opens: %v", path, err)
		k.broken = true
		return k
	}
	var f keyFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var tail any
	valid := d.Decode(&f) == nil && d.Decode(&tail) == io.EOF && f.Version == keyVersion && len(f.People) <= maxTriesPeople
	for person, e := range f.People {
		if !validPersonID(person) || !e.valid((*keyCredential).valid) {
			valid = false
		}
	}
	if !valid {
		log.Printf("vault key: %s not valid, the key of nobody opens", path)
		k.broken = true
		return k
	}
	if f.People == nil {
		f.People = map[string]keyEntry{}
	}
	k.f = f
	return k
}

func (k *keyStore) save() error {
	if k.broken {
		return errors.New("vault key file not valid")
	}
	data, err := json.Marshal(k.f)
	if err != nil {
		return err
	}
	return writeAtomic(k.path, data)
}

// Has tells whether the vault of person opens by a security key.
func (k *keyStore) Has(person string) bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.f.People[person].empty()
}

// entry is what is kept for person, empty without.
func (k *keyStore) entry(person string) keyEntry {
	if k == nil {
		return keyEntry{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.f.People[person]
}

// update is pinStore.update.
func (k *keyStore) update(person string, change func(keyEntry) keyEntry) error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return updateEntry(k.f.People, person, change, k.save)
}

// Prepare keeps c pending for person.
func (k *keyStore) Prepare(person string, c *keyCredential) error {
	return k.update(person, func(e keyEntry) keyEntry { return e.with(c) })
}

// Forget removes person, her vault opening in another mode.
func (k *keyStore) Forget(person string) error {
	return k.update(person, func(keyEntry) keyEntry { return keyEntry{} })
}

// keyError tells the person what the key said; opening tells whether the
// key is the one of the vault, a blocked one then sent to the recovery.
func keyError(err error, opening bool) error {
	switch {
	case errors.Is(err, fido2.ErrWrongPIN):
		if opening {
			return errVaultWrong
		}
		return errKeyWrongPIN
	case errors.Is(err, fido2.ErrReplug):
		return errKeyReplug
	case errors.Is(err, fido2.ErrBlocked):
		if opening {
			return errKeyBlocked
		}
		return errKeyBlockedNew
	case errors.Is(err, fido2.ErrTouch):
		return errKeyTouch
	case errors.Is(err, fido2.ErrOtherKey):
		return errKeyOther
	case errors.Is(err, fido2.ErrUnsupported):
		return errKeyUnsupported
	case errors.Is(err, fido2.ErrPINForm):
		return errKeyPINForm
	}
	log.Printf("vault key: %v", err)
	return errVaultFailed
}

// keyOffered tells whether a security key may protect a vault here: the
// tools installed, the key read on the computer or through the USB VM,
// before the opening too.
func (v *vaults) keyOffered() bool {
	return v.keys != nil && !v.keys.broken && v.holdKey != nil && v.fido.Run != nil && fido2Available()
}

// fido2Available is fido2.Available; moved by tests.
var fido2Available = fido2.Available

// checkKeyPIN bounds a code typed for a key: it goes on one line to the
// tools.
func checkKeyPIN(pin string) error {
	if fido2.CheckPIN(pin) != nil {
		return errKeyPINForm
	}
	return nil
}

// enrollKey makes the plugged key protect the vault of person under pin:
// the key gets pin when it has none, a credential is made on it (a touch),
// then the value of the vault asked (a touch). It returns the value, the
// credential kept pending. With v.mu held.
func (v *vaults) enrollKey(ctx context.Context, path, person, pin string) ([]byte, error) {
	has, err := v.fido.HasPIN(ctx, path)
	if err != nil {
		return nil, keyError(err, false)
	}
	if !has {
		if err := v.newKeyPIN(pin); err != nil {
			return nil, err
		}
		v.probeMu.Lock()
		v.probed = nil
		v.probeMu.Unlock()
		if err := v.fido.SetPIN(ctx, path, pin); err != nil {
			return nil, keyError(err, false)
		}
	}
	credential, err := v.fido.Enroll(ctx, path, pin, person)
	if err != nil {
		return nil, keyError(err, false)
	}
	salt := make([]byte, fido2.SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, errVaultFailed
	}
	raw, err := v.fido.Secret(ctx, path, pin, credential, salt)
	if err != nil {
		return nil, keyError(err, false)
	}
	defer clear(raw)
	if err := v.keys.Prepare(person, &keyCredential{Credential: credential, Salt: salt}); err != nil {
		log.Printf("vault key: %v", err)
		return nil, errVaultFailed
	}
	return []byte(hex.EncodeToString(raw)), nil
}

// keySecret is a value of a vault the key gave back, by the credential at
// of the entry.
type keySecret struct {
	secret []byte
	at     int
}

// keySecrets asks the key at path for the values of the vault of person
// under pin, hers then the pending ones: the key that has none is not
// hers. With v.mu held.
func (v *vaults) keySecrets(ctx context.Context, path, person, pin string) ([]keySecret, error) {
	var out []keySecret
	var last error
	for at, c := range v.keys.entry(person).all() {
		if c == nil {
			continue
		}
		raw, err := v.fido.Secret(ctx, path, pin, c.Credential, c.Salt)
		if errors.Is(err, fido2.ErrOtherKey) {
			last = err
			continue
		}
		if err != nil {
			for _, s := range out {
				clear(s.secret)
			}
			return nil, keyError(err, true)
		}
		out = append(out, keySecret{secret: []byte(hex.EncodeToString(raw)), at: at})
		clear(raw)
	}
	if len(out) == 0 {
		if last == nil {
			return nil, errVaultFailed
		}
		return nil, keyError(last, true)
	}
	return out, nil
}

// keyCheckWait bounds the wait of CheckKey for a change, and keyProbe the
// reading of the key.
const (
	keyCheckWait = 15 * time.Second
	keyProbe     = 10 * time.Second
)

// CheckKey tells the security key that would protect the vault, once it
// differs from seen, or after keyCheckWait: the screen asks to plug it in,
// says it is read, then asks the code of the key, or one to choose for it.
// Only whether a key is plugged in and has a code: nothing that opens
// anything. A key that could not be taken is taken again once per call,
// not within it, so that a failure answered at once does not loop.
func (v *vaults) CheckKey(ctx context.Context, seen *agentv1.SecurityKeyCheck) (*agentv1.SecurityKeyCheck, error) {
	if !v.keyOffered() || v.keyPresence == nil {
		return nil, errKeyNotOffered
	}
	ctx, cancel := context.WithTimeout(ctx, keyCheckWait)
	defer cancel()
	retry := true
	for {
		check, changed, read := v.readKey(retry)
		retry = false
		if v.keysInIslets != nil {
			check.InIslets = v.keysInIslets()
		}
		// A key on a socket the computer keeps is not used: said, so that
		// the person plugs it in elsewhere (ARCHITECTURE.md 11.6.1, « Clé
		// de sécurité »).
		var elsewhereChanged <-chan struct{}
		if v.keyElsewhere != nil {
			var elsewhere bool
			if elsewhere, elsewhereChanged = v.keyElsewhere(); elsewhere && check.Plugged == agentv1.SecurityKeyCheck_PLUGGED_NONE {
				check.Error = errKeyElsewhere.Error()
			}
		}
		if check.Error == "" && check.Plugged == agentv1.SecurityKeyCheck_PLUGGED_NONE && v.keyDown != nil && v.keyDown() {
			check.Error = errKeyDown.Error()
		}
		if !proto.Equal(check, seen) {
			return check, nil
		}
		select {
		case <-changed:
		case <-read:
		case <-elsewhereChanged:
		case <-ctx.Done():
			return check, nil
		}
	}
}

// readKey tells the keys plugged in, and whether the one alone has a code:
// read once per plug, in the background, reading it through the USB VM
// taking it a moment from an islet that has it. Until then, the key is
// said being read, and read is closed once it is; retry takes again a key
// that could not be taken, its failure said meanwhile.
func (v *vaults) readKey(retry bool) (check *agentv1.SecurityKeyCheck, changed, read <-chan struct{}) {
	ids, changed := v.keyPresence()
	switch {
	case len(ids) == 0:
		return &agentv1.SecurityKeyCheck{Plugged: agentv1.SecurityKeyCheck_PLUGGED_NONE}, changed, nil
	case len(ids) > 1:
		return &agentv1.SecurityKeyCheck{Plugged: agentv1.SecurityKeyCheck_PLUGGED_SEVERAL}, changed, nil
	}
	id := ids[0]
	v.probeMu.Lock()
	defer v.probeMu.Unlock()
	known := v.probed != nil && v.probedID == id
	if known && !(retry && v.probeFailed) && v.reading != id {
		return proto.Clone(v.probed).(*agentv1.SecurityKeyCheck), changed, nil
	}
	if v.reading != id {
		v.reading, v.readDone = id, make(chan struct{})
		go v.probeKey(id, v.readDone)
	}
	if known {
		return proto.Clone(v.probed).(*agentv1.SecurityKeyCheck), changed, v.readDone
	}
	return &agentv1.SecurityKeyCheck{Plugged: agentv1.SecurityKeyCheck_PLUGGED_ONE, Reading: true}, changed, v.readDone
}

// probeKey reads whether the key id has a code, between the operations on
// the key (v.mu), within keyProbe, then closes done.
func (v *vaults) probeKey(id string, done chan struct{}) {
	check := &agentv1.SecurityKeyCheck{Plugged: agentv1.SecurityKeyCheck_PLUGGED_ONE}
	failed := false
	v.mu.Lock()
	if v.holdKey == nil {
		check.Error, failed = errKeyNotOffered.Error(), true
	} else if path, release, err := v.holdKey(); err != nil {
		// Taken by an operation, or gone: taken again at the next call.
		check.Error, failed = err.Error(), true
	} else {
		probe, cancel := context.WithTimeout(context.Background(), keyProbe)
		check.HasCode, err = v.fido.HasPIN(probe, path)
		cancel()
		release()
		if err != nil {
			check.Error = keyError(err, false).Error()
		}
	}
	v.mu.Unlock()
	v.probeMu.Lock()
	v.probed, v.probedID, v.probeFailed = check, id, failed
	if v.readDone == done {
		v.reading, v.readDone = "", nil
	}
	v.probeMu.Unlock()
	close(done)
}
