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

// pinEntry is what is kept of the vault of a person that opens by a PIN, or
// is about to (codeEntry).
type pinEntry = codeEntry[sealedKey]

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
		if !validPersonID(person) || !e.valid((*sealedKey).valid) {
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
	return !p.f.People[person].empty()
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

// entry is what is kept for person, empty without.
func (p *pinStore) entry(person string) pinEntry {
	if p == nil {
		return pinEntry{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.f.People[person]
}

// update changes what is kept for person, on the disk once it returns; not
// written, the memory keeps what it had.
func (p *pinStore) update(person string, change func(pinEntry) pinEntry) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return updateEntry(p.f.People, person, change, p.save)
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
	if p == nil || p.tpm == nil {
		return nil, errors.New("no TPM")
	}
	raw := make([]byte, vaultKeyLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	defer clear(raw)
	public, private, err := p.tpm.Seal(raw, pinAuth(pin))
	if err != nil {
		return nil, err
	}
	if err := p.update(person, func(e pinEntry) pinEntry { return e.with(&sealedKey{Public: public, Private: private}) }); err != nil {
		return nil, err
	}
	return []byte(hex.EncodeToString(raw)), nil
}

// Forget removes person and her keys, her vault opening in another mode.
func (p *pinStore) Forget(person string) error {
	return p.update(person, func(pinEntry) pinEntry { return pinEntry{} })
}

// pinKey is a key of a vault the PIN gave back, the one at of the entry.
type pinKey struct {
	secret []byte
	at     int
}

// Keys gives the keys of the vault of person the PIN unseals, hers then
// the pending ones: errVaultWrong when the PIN opens none.
func (p *pinStore) Keys(person, pin string) ([]pinKey, error) {
	if p.tpm == nil {
		return nil, errVaultTPM
	}
	var keys []pinKey
	wrong := false
	for at, key := range p.entry(person).all() {
		if key == nil {
			continue
		}
		raw, err := p.tpm.Unseal(key.Public, key.Private, pinAuth(pin))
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
		keys = append(keys, pinKey{secret: []byte(hex.EncodeToString(raw)), at: at})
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

// Sealed tells how many keys are kept for person: hers and the pending ones.
func (p *pinStore) Sealed(person string) int {
	n := 0
	for _, k := range p.entry(person).all() {
		if k != nil {
			n++
		}
	}
	return n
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
