package enrollment

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
)

// The people of an initial configuration (ARCHITECTURE.md 6.0, « Premier
// démarrage et inscription », 6.0.1): each, by the identifier the MDM
// gives her, which is that of her policy and hers on the computer, her
// name, the print of her activation code and her secrets, sealed under
// that code in the format of an export made with an activation code
// (ARCHITECTURE.md 8.6). The computer cannot open them before she types
// her code: what it checks before keeping the response is their form
// alone; osixia-atoll-agent reads their content strictly when her code
// opens them (agent/internal/policybundle).

// MaxPeople bounds the people of an initial configuration, as many as
// osixia-atoll-agent keeps.
const MaxPeople = 32

// Person is a person of an initial configuration, read by
// ReadConfiguration.
type Person struct {
	ID   string
	Name string
	// Activation is the print of her activation code (ActivationPrint).
	Activation [sha256.Size]byte
	// Secrets, nil without any, are sealed under her activation code.
	Secrets *enrollmentv1.SealedSecrets
}

var personID = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// The format of the part of a person in an export made with an activation
// code, as osixia-atoll-agent reads it (agent/internal/policybundle and
// transfer_activation.go): the manifest of an export, format 3, protected
// by a generated code (Argon2id, AES-256-GCM); that code wrapped by
// AES-256-GCM under a key drawn from the activation code and the
// identifier of the person, bound to it. The agent tests that what
// SealSecrets makes opens there.
const (
	sealedFormat     = 3
	sealedProtection = "generated-code"
	sealedTime       = 3
	sealedMemory     = 64 << 10
	sealedThreads    = 1
	sealedSalt       = 16
	codeAlphabet     = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	codeLength       = 24
	gcmNonce         = 12
	gcmTag           = 16
)

// ActivationPrint is the print of an activation code as an admission keeps
// it: the SHA-256 of the code read with the tolerance of a recovery code
// (small letters, spaces and dashes, O for 0, I and L for 1); false when
// it cannot be one.
func ActivationPrint(code string) ([sha256.Size]byte, bool) {
	normalized, ok := normalizeCode(code)
	if !ok {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256([]byte(normalized)), true
}

func normalizeCode(typed string) (string, bool) {
	if len(typed) > 256 {
		return "", false
	}
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch r {
		case ' ', '-', '\t':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(codeAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	return b.String(), b.Len() == codeLength
}

func newCode() (string, error) {
	b := make([]byte, codeLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = codeAlphabet[b[i]%32]
	}
	return string(b), nil
}

// activationAEAD seals the code of the part of the person id under her
// activation code.
func activationAEAD(id, code string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("osixia-atoll pending activation v1\x00" + id + "\x00" + code))
	defer clear(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type sealedKDF struct {
	Salt    []byte `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
}

type sealedEnvelope struct {
	Format     int             `json:"format"`
	Protection string          `json:"protection"`
	Content    json.RawMessage `json:"content,omitempty"`
	KDF        *sealedKDF      `json:"kdf,omitempty"`
	Nonce      []byte          `json:"nonce,omitempty"`
	Sealed     []byte          `json:"sealed,omitempty"`
}

type sealedContent struct {
	Archive  json.RawMessage `json:"archive"`
	Files    []string        `json:"files"`
	StreamID []byte          `json:"streamID"`
}

type sealedArchive struct {
	Purpose   string         `json:"purpose"`
	BaseState bool           `json:"baseState"`
	People    []sealedPerson `json:"people"`
}

type sealedPerson struct {
	Agent   map[string][]byte `json:"agent,omitempty"`
	Key     string            `json:"key"`
	Name    string            `json:"name"`
	Policy  json.RawMessage   `json:"policy"`
	Secrets []string          `json:"secrets,omitempty"`
}

// SealSecrets seals, for the MDM, the secrets of the person id under her
// activation code: state, her settings that hold them, by the names
// osixia-atoll-agent keeps them under (agent/internal/transferstate:
// network-state.pb for her private networks, wifi.pb for her Wi-Fi and
// 802.1X accounts, given-catalog-tokens.json for the tokens of her
// catalogs), and secrets, the keys of each secret they hold, as the agent
// lists them. Her policy is not in it: it is among the documents. The
// agent checks the content when her code opens it, and refuses it there
// if it does not hold what secrets says.
func SealSecrets(id, activationCode string, state map[string][]byte, secrets []string) (*enrollmentv1.SealedSecrets, error) {
	code, ok := normalizeCode(activationCode)
	if !personID.MatchString(id) || !ok || len(state) == 0 {
		return nil, errArtifact
	}
	secrets = slices.Sorted(slices.Values(secrets))
	archive, err := json.Marshal(sealedArchive{Purpose: "restore", People: []sealedPerson{{Agent: state, Key: id, Policy: json.RawMessage(`{}`), Secrets: secrets}}})
	if err != nil {
		return nil, err
	}
	streamID := make([]byte, 32)
	if _, err := rand.Read(streamID); err != nil {
		return nil, err
	}
	content, err := json.Marshal(sealedContent{Archive: archive, Files: []string{}, StreamID: streamID})
	if err != nil {
		return nil, err
	}
	part, err := newCode()
	if err != nil {
		return nil, err
	}
	k := sealedKDF{Salt: make([]byte, sealedSalt), Time: sealedTime, Memory: sealedMemory, Threads: sealedThreads}
	if _, err := rand.Read(k.Salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(part), k.Salt, k.Time, k.Memory, k.Threads, 32)
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcmNonce)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	manifest, err := json.Marshal(sealedEnvelope{Format: sealedFormat, Protection: sealedProtection, KDF: &k, Nonce: nonce,
		Sealed: gcm.Seal(nil, nonce, content, []byte("osixia-atoll policy 3 "+sealedProtection))})
	if err != nil {
		return nil, err
	}
	wrap, err := activationAEAD(id, code)
	if err != nil {
		return nil, err
	}
	wrapNonce := make([]byte, gcmNonce)
	if _, err := rand.Read(wrapNonce); err != nil {
		return nil, err
	}
	s := &enrollmentv1.SealedSecrets{Manifest: manifest, Nonce: wrapNonce, Wrapped: wrap.Seal(nil, wrapNonce, []byte(part), []byte(id))}
	if !validSealed(s) {
		return nil, errArtifact
	}
	return s, nil
}

// validSealed checks the form of sealed secrets, all the computer can
// before the activation code opens them: the envelope of a manifest
// protected by a generated code, decoded strictly, its derivation within
// the bounds the agent accepts, and the wrapped code of its exact size.
func validSealed(s *enrollmentv1.SealedSecrets) bool {
	if s == nil || len(s.Nonce) != gcmNonce || len(s.Wrapped) != codeLength+gcmTag || len(s.Manifest) == 0 || len(s.Manifest) > MaxConfiguration {
		return false
	}
	var e sealedEnvelope
	d := json.NewDecoder(bytes.NewReader(s.Manifest))
	d.DisallowUnknownFields()
	var tail any
	if d.Decode(&e) != nil || d.Decode(&tail) != io.EOF {
		return false
	}
	k := e.KDF
	return e.Format == sealedFormat && e.Protection == sealedProtection && len(e.Content) == 0 && k != nil &&
		len(k.Salt) == sealedSalt && k.Time >= 1 && k.Time <= sealedTime && k.Memory >= 8<<10 && k.Memory <= sealedMemory &&
		k.Threads == sealedThreads && len(e.Nonce) == gcmNonce && len(e.Sealed) >= gcmTag
}

// validPersonName is a name as the start window keeps it: printable,
// trimmed, at most 64 characters.
func validPersonName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 64 &&
		!strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) })
}

// readPeople reads the people of c strictly: bounded, each identifier
// valid and given once, with her policy among the documents (policies, by
// identifier), a name, the print of her activation code, and her secrets
// well formed. A configuration gives at least one person: a computer an
// organization enrolls is never taken by whoever starts it first, without
// an activation code (ARCHITECTURE.md 6.0).
func readPeople(c *enrollmentv1.InitialConfiguration, policies map[string]bool) ([]Person, error) {
	if len(c.People) == 0 {
		return nil, errors.New("no person")
	}
	if len(c.People) > MaxPeople {
		return nil, errors.New("too many people")
	}
	var people []Person
	seen := map[string]bool{}
	for i, p := range c.People {
		switch {
		case p == nil || !personID.MatchString(p.Id):
			return nil, errors.New("invalid identifier of a person")
		case seen[p.Id]:
			return nil, errors.New("person given twice")
		case !policies[p.Id]:
			return nil, errors.New("person without a policy")
		case !validPersonName(p.Name):
			return nil, errors.New("invalid name of a person")
		case len(p.ActivationCode) != sha256.Size:
			return nil, errors.New("invalid print of an activation code")
		case p.Secrets != nil && !validSealed(p.Secrets):
			return nil, errors.New("invalid secrets of a person")
		}
		seen[p.Id] = true
		person := Person{ID: p.Id, Name: p.Name, Secrets: c.People[i].Secrets}
		copy(person.Activation[:], p.ActivationCode)
		people = append(people, person)
	}
	return people, nil
}
