package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"sync"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// The code of unlocking as a PIN (ARCHITECTURE.md 6.0.1, « Forme du code de
// déverrouillage »). Where the TPM is usable and the limit of its tries
// protected by an authorization of its lockout, the vault of a person opens
// by a random key, never by what she types: osixia-atoll-agent draws the key, puts
// it as the secret of the vault and has the TPM seal it under an
// authorization of the PIN, as the administrator code (ARCHITECTURE.md
// 12.10). Nothing that checks the PIN stays on the disk; the TPM limits
// its tries, osixia-atoll-agent those of each person before (vault.go). The mode
// of a person is kept: a TPM that fails never makes her code a long one.
// Elsewhere, the code typed is the secret of the vault, as before.

// pinTPM is the TPM of the computer on our ISO, nil without one or in a
// session added to a Linux, whose TPM is not ours (ARCHITECTURE.md 12.10).
func pinTPM(iso bool) pinSealer {
	const path = "/dev/tpmrm0"
	if !iso {
		return nil
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return tpmseal.TPM{Path: path}
}

// pinSealer is the TPM.
type pinSealer interface {
	Seal(data, auth []byte) (public, private []byte, err error)
	Unseal(public, private, auth []byte) ([]byte, error)
	ChangeAuth(public, private, old, auth []byte) ([]byte, error)
	Lockout() (tpmseal.Lockout, error)
}

// The limit of the tries a PIN asks of the TPM: protected, at most
// pinMaxTries wrong values before it waits, then at least pinInterval
// between two (ARCHITECTURE.md 12.10). Its settings are those of the TPM:
// go-tpm does not send the command that changes them.
const (
	pinMaxTries = 32
	pinInterval = 600 // seconds
)

// strictLockout tells a limit a PIN may rely on.
func strictLockout(l tpmseal.Lockout) bool {
	return l.Protected && l.MaxTries > 0 && l.MaxTries <= pinMaxTries && l.Interval >= pinInterval
}

// sealedKey is the object the TPM sealed: the key of a vault.
type sealedKey struct {
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

func (k *sealedKey) valid() bool {
	return k != nil && len(k.Public) > 0 && len(k.Public) < 4096 && len(k.Private) > 0 && len(k.Private) < 4096
}

// pinEntry is the key of the vault of a person, and the one of a change
// under way (a creation, a recovery): put in the vault, it replaces Key; an
// interruption leaves both, tried in turn.
type pinEntry struct {
	Key     *sealedKey `json:"key,omitempty"`
	Pending *sealedKey `json:"pending,omitempty"`
}

type pinFile struct {
	Version int                 `json:"version"`
	People  map[string]pinEntry `json:"people"`
}

const (
	pinVersion = 1
	maxPinFile = 1 << 20
	// vaultKeyLen is the size of the key of a vault, given to cryptsetup in
	// hexadecimal.
	vaultKeyLen = 32
)

var (
	errVaultEmpty   = errors.New("Choisissez un code de déverrouillage.")
	errVaultTPMWait = errors.New("Trop d’essais sur cet ordinateur : réessayez dans quelques minutes.")
	errVaultTPM     = errors.New("Votre code de déverrouillage ne peut pas être vérifié sur cet ordinateur : utilisez « Code oublié ? ».")
)

// pinStore keeps the sealed keys of the vaults, in a file of root alone.
type pinStore struct {
	path string
	tpm  pinSealer
	mu   sync.Mutex
	f    pinFile
	// protected caches what the TPM said of its limit, asked once: it
	// changes only when osixia-atoll-agent sets it (ARCHITECTURE.md 12.10), and the
	// state of the vault is given in every response.
	protected *bool
	// broken: the file does not read. Nobody's key is known, each code is
	// tried as the secret itself, the people with a PIN go through their
	// recovery, and nothing is written over the file, nor any new PIN made.
	broken bool
}

// openPins reads the keys kept in path; tpm is nil without a TPM.
func openPins(path string, tpm pinSealer) *pinStore {
	p := &pinStore{path: path, tpm: tpm, f: pinFile{Version: pinVersion, People: map[string]pinEntry{}}}
	opened, err := os.Open(path)
	var data []byte
	if err == nil {
		data, err = io.ReadAll(io.LimitReader(opened, maxPinFile+1))
		opened.Close()
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return p
	case err != nil || len(data) > maxPinFile:
		log.Printf("vault PIN: %s not read, the PIN of nobody opens: %v", path, err)
		p.broken = true
		return p
	}
	var f pinFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var tail any
	valid := d.Decode(&f) == nil && d.Decode(&tail) == io.EOF && f.Version == pinVersion && len(f.People) <= maxTriesPeople
	for person, e := range f.People {
		if !validPersonID(person) || e.Key == nil && e.Pending == nil || e.Key != nil && !e.Key.valid() || e.Pending != nil && !e.Pending.valid() {
			valid = false
		}
	}
	if !valid {
		log.Printf("vault PIN: %s not valid, the PIN of nobody opens", path)
		p.broken = true
		return p
	}
	if f.People == nil {
		f.People = map[string]pinEntry{}
	}
	p.f = f
	return p
}

func (p *pinStore) save() error {
	if p.broken {
		return errors.New("vault PIN file not valid")
	}
	data, err := json.Marshal(p.f)
	if err != nil {
		return err
	}
	return writeAtomic(p.path, data)
}

// Has tells whether the vault of person opens by a PIN.
func (p *pinStore) Has(person string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.f.People[person]
	return ok
}

// Available tells whether a new code is a PIN: a TPM whose limit of tries
// is protected, and a file that reads.
func (p *pinStore) Available() bool {
	if p == nil || p.tpm == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.broken {
		return false
	}
	if p.protected == nil {
		l, err := p.tpm.Lockout()
		if err != nil {
			// Asked again next time: the TPM may answer then.
			log.Printf("vault PIN: the TPM does not say whether its tries are protected: %v", err)
			return false
		}
		protected := strictLockout(l)
		if l.Protected && !protected {
			log.Printf("vault PIN: the limit of the TPM is too loose for a PIN: %+v", l)
		}
		p.protected = &protected
	}
	return *p.protected
}

// Reset forgets what the TPM said of its limit, changed by osixia-atoll-agent.
func (p *pinStore) Reset() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.protected = nil
	p.mu.Unlock()
}

// HasKey tells whether the vault of person has a key of her own, not only
// that of a change under way: without, the code she had before may still
// be its secret.
func (p *pinStore) HasKey(person string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.f.People[person].Key != nil
}

// pinAuth is the authorization of the sealed key: a digest of the PIN, the
// size the TPM takes, as that of the administrator code.
func pinAuth(pin string) []byte {
	sum := sha256.Sum256([]byte(pin))
	return sum[:]
}

// Prepare draws the key of a new secret of the vault of person, has it
// sealed under pin, and keeps it pending: the secret to give the vault.
func (p *pinStore) Prepare(person, pin string) ([]byte, error) {
	raw := make([]byte, vaultKeyLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	defer clear(raw)
	public, private, err := p.tpm.Seal(raw, pinAuth(pin))
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.f.People[person]
	e.Pending = &sealedKey{Public: public, Private: private}
	p.f.People[person] = e
	if err := p.save(); err != nil {
		return nil, err
	}
	return []byte(hex.EncodeToString(raw)), nil
}

// Commit makes the pending key of person hers, once in the vault.
func (p *pinStore) Commit(person string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.f.People[person]
	if !ok || e.Pending == nil {
		return nil
	}
	p.f.People[person] = pinEntry{Key: e.Pending}
	return p.save()
}

// Drop forgets the pending key of person, the vault refused or not made.
func (p *pinStore) Drop(person string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.f.People[person]
	if !ok || e.Pending == nil {
		return
	}
	e.Pending = nil
	if e.Key == nil {
		delete(p.f.People, person)
	} else {
		p.f.People[person] = e
	}
	if err := p.save(); err != nil {
		log.Printf("vault PIN: %v", err)
	}
}

// Forget removes person and her keys, her vault made in another mode.
func (p *pinStore) Forget(person string) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.f.People[person]; !ok {
		return nil
	}
	delete(p.f.People, person)
	return p.save()
}

// pinKey is a key of a vault the PIN gave back, pending or not.
type pinKey struct {
	secret  []byte
	pending bool
}

// Keys gives the keys of the vault of person the PIN unseals, hers then
// the pending one: errVaultWrong when the PIN opens neither.
func (p *pinStore) Keys(person, pin string) ([]pinKey, error) {
	if p.tpm == nil {
		return nil, errVaultTPM
	}
	p.mu.Lock()
	e := p.f.People[person]
	p.mu.Unlock()
	var keys []pinKey
	wrong := false
	for _, k := range []struct {
		key     *sealedKey
		pending bool
	}{{e.Key, false}, {e.Pending, true}} {
		if k.key == nil {
			continue
		}
		raw, err := p.tpm.Unseal(k.key.Public, k.key.Private, pinAuth(pin))
		switch {
		case errors.Is(err, tpmseal.ErrAuth):
			wrong = true
			continue
		case errors.Is(err, tpmseal.ErrLockout):
			return nil, errVaultTPMWait
		case err != nil:
			log.Printf("vault PIN: %v", err)
			return nil, errVaultTPM
		case len(raw) != vaultKeyLen:
			clear(raw)
			return nil, errVaultTPM
		}
		keys = append(keys, pinKey{secret: []byte(hex.EncodeToString(raw)), pending: k.pending})
		clear(raw)
	}
	if len(keys) == 0 && wrong {
		return nil, errVaultWrong
	}
	if len(keys) == 0 {
		return nil, errVaultTPM
	}
	return keys, nil
}

// Change seals the keys of person under next in place of current.
func (p *pinStore) Change(person, current, next string) error {
	if p.tpm == nil {
		return errVaultTPM
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.f.People[person]
	if !ok {
		return errVaultTPM
	}
	changed := pinEntry{}
	for _, k := range []struct {
		from *sealedKey
		to   **sealedKey
	}{{e.Key, &changed.Key}, {e.Pending, &changed.Pending}} {
		if k.from == nil {
			continue
		}
		private, err := p.tpm.ChangeAuth(k.from.Public, k.from.Private, pinAuth(current), pinAuth(next))
		switch {
		case errors.Is(err, tpmseal.ErrAuth):
			return errVaultWrong
		case errors.Is(err, tpmseal.ErrLockout):
			return errVaultTPMWait
		case err != nil:
			log.Printf("vault PIN: %v", err)
			return errVaultTPM
		}
		*k.to = &sealedKey{Public: k.from.Public, Private: private}
	}
	p.f.People[person] = changed
	return p.save()
}

// checkNewPIN bounds a PIN the person chooses: none empty, no other
// constraint for now (ARCHITECTURE.md 6.0.1).
func checkNewPIN(pin string) error {
	switch {
	case !utf8.ValidString(pin) || len(pin) > maxSecret:
		return errVaultLong
	case pin == "":
		return errVaultEmpty
	}
	return nil
}
