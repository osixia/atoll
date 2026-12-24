package admin

// The change of the administrator code after its use, on a computer
// managed by an MDM (ARCHITECTURE.md 12.10, « Rotation du code sur un
// poste géré »). After a use, the code in hand, osixia-atoll-agent draws a
// new code and prepares all it opens, beside the code of now, never in its
// place: a new pair of recovery under it (recoverykey.Renew), the
// authorization of the lockout of the TPM copied into an index under it
// (bring), and the code encrypted for the MDM alone. The code of now keeps
// opening all until the MDM confirms it keeps the new one
// (ConfirmRotation): the new one then takes its place in a single write,
// and the code of before opens nothing more. One change waits at a time:
// the uses that follow keep it. The code drawn is never kept in clear.
//
// The first code of a computer an MDM manages is such a change, with no code
// of now beside it (PrepareFirst): until its confirmation no code opens
// anything, and the mode stays closed (ManagedWhen).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"log"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"github.com/osixia/atoll/contracts/orgfile"
)

// DrawnLength is the length of a code the computer draws: characters of
// secretcode.Alphabet, 125 bits, read with the tolerance of the recovery
// code of a vault (Canonical); not secretcode.Length, which the admission
// of a person takes for an activation code.
const DrawnLength = 25

// maxSealed bounds the code sealed for the MDM.
const maxSealed = 4096

// pendingCode is the change waiting for the MDM: its identifier, the
// protection under the new code, the new code sealed for the MDM, and the
// SHA-256 of the encryption key of the MDM it is sealed for.
type pendingCode struct {
	ID     []byte           `json:"id"`
	Key    recoverykey.File `json:"key"`
	Sealed []byte           `json:"sealed"`
	For    []byte           `json:"for"`
}

func (p *pendingCode) valid() bool {
	return len(p.ID) == orgfile.AdministratorCodeID && p.Key.Valid() && len(p.Sealed) > 0 && len(p.Sealed) <= maxSealed && len(p.For) == sha256.Size
}

// Canonical is the form of a code checked: a code of DrawnLength
// characters of secretcode.Alphabet, as typed with spaces or dashes,
// lower case, O for 0, I or L for 1, comes back in its form drawn; any
// other code as it is. The same at setting and at checking, so a code
// chosen on the computer is never read otherwise.
func Canonical(code string) string {
	if len(code) > MaxCode {
		return code
	}
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch r {
		case ' ', '-', '\t':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(secretcode.Alphabet, r) || b.Len() == DrawnLength {
			return code
		}
		b.WriteRune(r)
	}
	if b.Len() != DrawnLength {
		return code
	}
	return b.String()
}

// drawCode draws a code of DrawnLength characters, each from a byte of
// its own, without bias: 32 divides 256.
func drawCode() (string, error) {
	b := make([]byte, DrawnLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = secretcode.Alphabet[b[i]%32]
	}
	return string(b), nil
}

// Rotation is the change of the code waiting for the MDM, as it is sent:
// its identifier, the new code sealed for the MDM, and the SHA-256 of the
// encryption key it is sealed for; Public is the recovery key of the new
// code, which marks its index of the lockout of the TPM.
type Rotation struct {
	ID, Sealed, For, Public []byte
}

// Rotation gives the change waiting, false without one.
func (a *Admin) Rotation() (Rotation, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.f.Pending
	if a.blocked || p == nil {
		return Rotation{}, false
	}
	return Rotation{ID: bytes.Clone(p.ID), Sealed: bytes.Clone(p.Sealed), For: bytes.Clone(p.For), Public: bytes.Clone(p.Key.Public)}, true
}

// CodeID is the identifier of the change that gave the code of now, drawn
// by the computer and confirmed by the MDM; nil for a code chosen on the
// computer, or none.
func (a *Admin) CodeID() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return nil
	}
	return bytes.Clone(a.f.CodeID)
}

// drawFor draws a code, and the identifier of its change, sealed for the
// MDM whose encryption key is mdmKey.
func drawFor(mdmKey []byte) (next string, id, sealed []byte, err error) {
	if next, err = drawCode(); err != nil {
		return "", nil, nil, ErrUnavailable
	}
	id = make([]byte, orgfile.AdministratorCodeID)
	if _, err := rand.Read(id); err != nil {
		return "", nil, nil, ErrUnavailable
	}
	sealed, err = orgfile.SealAdministratorCode(mdmKey, id, []byte(next))
	if err != nil || len(sealed) > maxSealed {
		log.Printf("administrator: code not sealed for the MDM: %v", err)
		return "", nil, nil, ErrUnavailable
	}
	return next, id, sealed, nil
}

// PrepareFirst draws the first code of a computer without one, sealed for
// the MDM whose encryption key is mdmKey, to wait for its confirmation
// (ConfirmRotation). The one waiting is kept, false then, unless it was
// sealed for another key: replaced in the same write. Nothing with a code
// set, or given by its print. Never on a computer without an MDM: the
// caller asks it.
func (a *Admin) PrepareFirst(mdmKey []byte) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return false, ErrUnavailable
	}
	print := sha256.Sum256(mdmKey)
	if !a.unset() || a.f.Pending != nil && bytes.Equal(a.f.Pending.For, print[:]) {
		return false, nil
	}
	next, id, sealed, err := drawFor(mdmKey)
	if err != nil {
		return false, err
	}
	k, err := recoverykey.Create(next, a.sealer)
	if err != nil {
		log.Printf("administrator protection creation: %v", err)
		return false, ErrUnavailable
	}
	if err := a.wait(&pendingCode{ID: id, Key: k, Sealed: sealed, For: print[:]}); err != nil {
		return false, err
	}
	return true, nil
}

// wait writes p, the change waiting for the MDM. With a.mu held.
func (a *Admin) wait(p *pendingCode) error {
	before := a.f
	a.f.Pending = p
	if err := a.save(); err != nil {
		a.f = before
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	log.Print("admin-code-drawn")
	return nil
}

// PrepareRotation draws, after a use of code, a new code sealed for the
// MDM whose encryption key is mdmKey, under which it makes a new pair of
// recovery keeping the one of now and every former one (recoverykey.Renew):
// code, checked by its caller just before, is counted again as any. bring
// is told the recovery key of the new pair and the new code before
// anything is written, to bring the authorization of the lockout of the
// TPM under it: an error from it leaves all as it was, and is returned.
// One change waiting is kept, nothing drawn: false then. Nothing without a
// code set. Never on a computer without an MDM: the caller asks it.
func (a *Admin) PrepareRotation(code string, mdmKey []byte, bring func(public []byte, next string) error) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return false, ErrUnavailable
	}
	if a.f.Key == nil || a.f.Pending != nil {
		return false, nil
	}
	if len(a.f.Key.Former)+1 > recoverykey.MaxFormer {
		return false, ErrTooManyFormer
	}
	next, id, sealed, err := drawFor(mdmKey)
	if err != nil {
		return false, err
	}
	code = Canonical(code)
	var k recoverykey.File
	if err := a.attempt(code, func() error { var e error; k, _, e = a.f.Key.Renew(code, next, a.sealer, nil); return e }); err != nil {
		return false, err
	}
	if bring != nil {
		if err := bring(k.Public, next); err != nil {
			return false, err
		}
	}
	print := sha256.Sum256(mdmKey)
	if err := a.wait(&pendingCode{ID: id, Key: k, Sealed: sealed, For: print[:]}); err != nil {
		return false, err
	}
	return true, nil
}

// ConfirmRotation is the MDM telling it keeps the code of the change id:
// the new code takes the place of the one of before, if any, which no longer
// opens anything, with the identifier of the change (CodeID). False, nothing
// done, for a change not waiting: confirmed already, dropped, or another;
// a confirmation said again is thus without effect.
func (a *Admin) ConfirmRotation(id []byte) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return false, ErrUnavailable
	}
	p := a.f.Pending
	if p == nil || len(id) != len(p.ID) || subtle.ConstantTimeCompare(id, p.ID) != 1 {
		return false, nil
	}
	before := a.f
	key := p.Key
	a.f.Key, a.f.Pending, a.f.CodeID = &key, nil, bytes.Clone(p.ID)
	if err := a.save(); err != nil {
		a.f = before
		a.blocked = true
		a.until = time.Time{}
		return false, ErrUnavailable
	}
	log.Print("admin-code-replaced")
	return true, nil
}

// DropRotation forgets the change waiting, the code of now kept: what it
// prepared no longer holds (another authorization of the lockout of the
// TPM, another key of the MDM, the computer no longer managed), or the
// code changes otherwise. No code needed: the new code had not replaced
// the one of now.
func (a *Admin) DropRotation() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked {
		return ErrUnavailable
	}
	if a.f.Pending == nil {
		return nil
	}
	before := a.f
	a.f.Pending = nil
	if err := a.save(); err != nil {
		a.f = before
		a.blocked = true
		a.until = time.Time{}
		return ErrUnavailable
	}
	log.Print("administrator: code drawn after a use dropped")
	return nil
}
