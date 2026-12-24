// Package policybundle is the export of the policy of a computer, carried
// on a key to another (ARCHITECTURE.md 8): a folder holding the policy, in
// FileName, and its files (contracts/policy Files), each named by its print
// with FileExt. The policy holds secrets, the passwords of the Wi-Fi of the
// organisation: protected by its own generated code or chosen password,
// it is sealed, its files with it; without, it is in
// clear, which the person was told. With an MDM, it will be signed by the
// MDM and sealed for one computer (Protection "mdm", refused until the
// computer has its identity). What comes from a key is not trusted: decoded
// strictly, its files checked by their print.
package policybundle

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"io"
	"slices"

	"golang.org/x/crypto/argon2"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

// Names in the folder of an export.
const (
	FileName = "osixia-atoll.policy"
	FileExt  = ".file"
	// DirPrefix begins the name of the folder, followed by the date.
	DirPrefix = "osixia-atoll-policy-"
)

// Format is the version of the file: a file of a newer one is refused, for
// an older Osixia Atoll cannot know what it would leave out.
const Format = 3

// MaxFile bounds the file of the policy, its logo included.
const MaxFile = 2 << 20

// The ways a file is protected.
const (
	None      = "none"
	Password  = "password"
	Generated = "generated-code"
	MDM       = "mdm"
)

// The derivation of the key from the password: Argon2id as the code of the
// administrator (agent/internal/admin).
const (
	kdfTime    = 3
	kdfMemory  = 64 << 10
	kdfThreads = 1
	keyLen     = 32
	saltLen    = 16
)

// Bounds of a derivation read from a file: no file makes the computer spend
// more than its own would.
const (
	maxTime   = kdfTime
	maxMemory = kdfMemory
)

var (
	ErrNeedsPassword = errors.New("Ce fichier est protégé : indiquez son mot de passe.")
	ErrWrongPassword = errors.New("Ce mot de passe n’ouvre pas ce fichier.")
	ErrOld           = errors.New("Cet export utilise un ancien format : refaites-le depuis l’ordinateur d’origine.")
	ErrNewer         = errors.New("Ce fichier vient d’une version plus récente d’Osixia Atoll : mettez d’abord cet ordinateur à jour.")
	ErrMDM           = errors.New("Ce fichier vient d’une organisation : cet ordinateur ne peut pas encore le lire.")
	errInvalid       = errors.New("Ce fichier n’est pas une politique d’Osixia Atoll.")
	errFile          = errors.New("Un fichier de cette politique n’est pas celui qu’elle désigne.")
)

type envelope struct {
	Format     int             `json:"format"`
	Protection string          `json:"protection"`
	Content    json.RawMessage `json:"content,omitempty"`

	KDF    *kdf   `json:"kdf,omitempty"`
	Nonce  []byte `json:"nonce,omitempty"`
	Sealed []byte `json:"sealed,omitempty"`
}

type kdf struct {
	Salt    []byte `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
}

type content struct {
	Archive json.RawMessage `json:"archive"`
	// Files are the prints of its files, in the folder as print+FileExt.
	Files    []string `json:"files"`
	StreamID []byte   `json:"streamID"`
}

// Bundle is a policy read from a file, and how to read its files.
type Bundle struct {
	Policy  policy.Policy
	Archive Archive
	Files   []string
	// GeneratedCode distinguishes tolerant codes from exact chosen passwords.
	Protected, GeneratedCode bool
	aead                     cipher.AEAD
	streamID                 []byte
	sealKDF                  *kdf
}

func sealer(password string, k kdf) (cipher.AEAD, error) {
	key := argon2.IDKey([]byte(password), k.Salt, k.Time, k.Memory, k.Threads, keyLen)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// The data the seals bind to: a file is that of its print only.
func policyAAD(protection string) []byte {
	return []byte("osixia-atoll policy " + fmt.Sprint(Format) + " " + protection)
}
func fileAAD(print string) []byte { return []byte("osixia-atoll file " + print) }

// Seal writes p as the file of an export, sealed by password unless it is
// empty, generated telling it uses a freshly generated code; the Bundle
// seals its files (SealFile).
func Seal(p policy.Policy, password string, generated bool) ([]byte, *Bundle, error) {
	person := Person{Key: "person", Name: "Utilisateur", Policy: p}
	for key := range PolicySecrets(p) {
		person.Secrets = append(person.Secrets, key)
	}
	slices.Sort(person.Secrets)
	return SealArchive(Archive{Purpose: "restore", People: []Person{person}}, password, generated)
}

func SealArchive(a Archive, password string, generated bool) ([]byte, *Bundle, error) {
	if err := a.Validate(); err != nil {
		return nil, nil, err
	}
	if generated {
		var ok bool
		password, ok = secretcode.Normalize(password)
		if !ok {
			return nil, nil, errInvalid
		}
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, nil, err
	}
	streamID := make([]byte, 32)
	if _, err := rand.Read(streamID); err != nil {
		return nil, nil, err
	}
	c, err := json.Marshal(content{Archive: raw, Files: append([]string{}, a.Files()...), StreamID: streamID})
	if err != nil {
		return nil, nil, err
	}
	b := &Bundle{Archive: a, Files: a.Files(), streamID: streamID, Protected: password != "", GeneratedCode: generated}
	e := envelope{Format: Format, Protection: None, Content: c}
	if password != "" {
		k := kdf{Salt: make([]byte, saltLen), Time: kdfTime, Memory: kdfMemory, Threads: kdfThreads}
		if _, err := rand.Read(k.Salt); err != nil {
			return nil, nil, err
		}
		if b.aead, err = sealer(password, k); err != nil {
			return nil, nil, err
		}
		nonce := make([]byte, b.aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, nil, err
		}
		protection := Password
		if generated {
			protection = Generated
		}
		b.sealKDF = &k
		e = envelope{Format: Format, Protection: protection, KDF: &k, Nonce: nonce, Sealed: b.aead.Seal(nil, nonce, c, policyAAD(protection))}
	}
	out, err := json.MarshalIndent(e, "", "\t")
	if err != nil {
		return nil, nil, err
	}
	if len(out) > MaxFile {
		return nil, nil, errors.New("Cette politique est trop grande pour être exportée.")
	}
	return append(out, '\n'), b, nil
}

// SealFile gives the file of print as it goes in the folder: sealed with
// the policy, or as it is.
func (b *Bundle) SealFile(print string, data []byte) ([]byte, error) {
	if b.aead == nil {
		return data, nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, data, fileAAD(print)), nil
}

// Open reads the file of an export, with password when it is protected,
// strictly; a file of a newer format, or of an MDM, is refused with its
// reason. Without the password, it gives ErrNeedsPassword with a Bundle
// telling whether it needs a generated code or an exact chosen password.
func Open(data []byte, password string) (*Bundle, error) {
	if len(data) == 0 || len(data) > MaxFile {
		return nil, errInvalid
	}
	var head struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(data, &head); err != nil || head.Format < 1 {
		return nil, errInvalid
	}
	if head.Format < Format {
		return nil, ErrOld
	}
	if head.Format > Format {
		return nil, ErrNewer
	}
	var e envelope
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var tail any
	if err := d.Decode(&e); err != nil || d.Decode(&tail) != io.EOF {
		return nil, errInvalid
	}
	b := &Bundle{}
	c := []byte(e.Content)
	switch e.Protection {
	case None:
		if len(c) == 0 || e.KDF != nil || e.Sealed != nil || len(e.Nonce) != 0 {
			return nil, errInvalid
		}
	case Password, Generated:
		k := e.KDF
		if k == nil || len(e.Nonce) != 12 || len(e.Sealed) < 16 || len(e.Content) != 0 || len(k.Salt) != saltLen || k.Time < 1 || k.Time > maxTime || k.Memory < 8<<10 || k.Memory > maxMemory || k.Threads < 1 || k.Threads > kdfThreads {
			return nil, errInvalid
		}
		if password == "" {
			// Said with whose password it is, for the person.
			return &Bundle{Protected: true, GeneratedCode: e.Protection == Generated}, ErrNeedsPassword
		}
		if e.Protection == Generated {
			var ok bool
			password, ok = secretcode.Normalize(password)
			if !ok {
				return nil, ErrWrongPassword
			}
		}
		aead, err := sealer(password, *k)
		if err != nil {
			return nil, err
		}
		if len(e.Nonce) != aead.NonceSize() {
			return nil, errInvalid
		}
		if c, err = aead.Open(nil, e.Nonce, e.Sealed, policyAAD(e.Protection)); err != nil {
			return nil, ErrWrongPassword
		}
		b.aead, b.Protected, b.GeneratedCode, b.sealKDF = aead, true, e.Protection == Generated, k
	case MDM:
		return nil, ErrMDM
	default:
		return nil, errInvalid
	}
	var inner content
	d = json.NewDecoder(bytes.NewReader(c))
	d.DisallowUnknownFields()
	if err := d.Decode(&inner); err != nil || d.Decode(&tail) != io.EOF {
		return nil, errInvalid
	}
	if len(inner.StreamID) != 32 {
		return nil, errInvalid
	}
	b.streamID = inner.StreamID
	a, err := parseArchive(inner.Archive)
	if err != nil {
		return nil, agentipc.Explain("policy of an export", "La politique de ce fichier est invalide.", err)
	}
	// Its files are those its policy refers to, no other.
	want := a.Files()
	if len(inner.Files) != len(want) {
		return nil, errInvalid
	}
	for i, f := range inner.Files {
		if f != want[i] || !policy.ValidFilePrint(f) {
			return nil, errInvalid
		}
	}
	b.Archive, b.Files = a, want
	if len(a.People) == 1 {
		b.Policy = a.People[0].Policy
	}
	return b, nil
}

// OpenFile gives the file of print from what the folder holds, opened and
// checked against its print.
func (b *Bundle) OpenFile(print string, data []byte) ([]byte, error) {
	if b.aead != nil {
		n := b.aead.NonceSize()
		if len(data) < n {
			return nil, errFile
		}
		var err error
		if data, err = b.aead.Open(nil, data[:n], data[n:], fileAAD(print)); err != nil {
			return nil, errFile
		}
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != print || len(data) > policy.MaxFile {
		return nil, errFile
	}
	return data, nil
}

func decode(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return errInvalid
	}
	return nil
}

// NewSealer prepares one independent export key before scanning people in
// turn. The final manifest is written only after all streams succeeded.
func NewSealer(password string, generated bool) (*Bundle, error) {
	_, b, err := SealArchive(Archive{Purpose: "restore", Computer: &policy.Computer{}}, password, generated)
	return b, err
}
func (b *Bundle) Manifest(a Archive) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(content{Archive: raw, Files: append([]string{}, a.Files()...), StreamID: b.streamID})
	if err != nil {
		return nil, err
	}
	e := envelope{Format: Format, Protection: None, Content: payload}
	if b.Protected {
		if b.aead == nil || b.sealKDF == nil {
			return nil, errInvalid
		}
		mode := Password
		if b.GeneratedCode {
			mode = Generated
		}
		nonce := make([]byte, b.aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		e = envelope{Format: Format, Protection: mode, KDF: b.sealKDF, Nonce: nonce, Sealed: b.aead.Seal(nil, nonce, payload, policyAAD(mode))}
	}
	output, err := json.MarshalIndent(e, "", "\t")
	if err != nil {
		return nil, err
	}
	if len(output) > MaxFile {
		return nil, errors.New("Cet export contient trop d’éléments.")
	}
	b.Archive, b.Files = a, a.Files()
	return append(output, '\n'), nil
}
