// Package orgfile reads, checks and signs the organization file
// (ARCHITECTURE.md 6.0, « Fichier d’organisation »), with or without an MDM.
// It comes from a USB key or an ISO: untrusted, decoded strictly, bounded,
// its signature checked before anything else is read, by a key that one of
// the CAs it names certifies (contracts/orgca).
package orgfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"time"
	"unicode/utf8"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/strict"
	"golang.org/x/crypto/argon2"
	"google.golang.org/protobuf/proto"
)

const (
	// Extension of the file on a key; Name, the one sealed in an ISO.
	Extension = ".atollorg"
	Name      = "osixia-atoll" + Extension
	// Max bounds the file.
	Max = 32 << 10
	// ExportManifest names the manifest of the export folder the file
	// designates, as osixia-atoll-agent writes it (policybundle.FileName);
	// MaxExportManifest bounds it (policybundle.MaxFile).
	ExportManifest    = "osixia-atoll.policy"
	MaxExportManifest = 2 << 20
	domain            = "osixia-atoll organization v1\x00"
)

var (
	ErrInvalid = errors.New("fichier d’organisation invalide")
	// ErrOtherOrganization refuses a file that takes the place of another
	// on a computer that keeps one, signed by a key that none of the CAs
	// it knows certifies (Follows).
	ErrOtherOrganization = errors.New("Ce fichier ne vient pas de votre organisation.")
	// ErrOlder refuses a file older, by its date of signature, than the one
	// it would take the place of (Follows).
	ErrOlder = errors.New("Ce fichier est plus ancien que celui de cet ordinateur.")
	encoding = proto.MarshalOptions{Deterministic: true}
)

// KEM is the encryption of what a computer sends its MDM.
var KEM = hpke.MLKEM768X25519()

// File is a checked organization file.
type File struct {
	*enrollmentv1.Organization
	// Certificate is that of the key that signed it, certified by one of
	// its authorities.
	Certificate []byte
	// Fingerprint is the SHA-256 of the file as it came.
	Fingerprint [sha256.Size]byte
}

// Read checks raw, a file kept since it was taken in (Accept): canonical
// encodings, the CAs it names (contracts/orgca), its signature by the key
// of the certificate it carries, which one of them certifies, their dates
// and revocation aside, checked when it came; the MDM, if any, at now (its
// TLS authority valid; now zero, its dates aside, for a file kept with the
// documents of its MDM, read again at each start); the print of the export
// it designates, if any, without an MDM. The export itself is checked
// against it where it is kept.
func Read(raw []byte, now time.Time) (*File, error) {
	return read(raw, now, orgca.Kept)
}

func read(raw []byte, now time.Time, at orgca.At) (*File, error) {
	if len(raw) > Max {
		return nil, ErrInvalid
	}
	envelope := new(enrollmentv1.OrganizationFile)
	org := new(enrollmentv1.Organization)
	if !canonical(raw, envelope) || !canonical(envelope.Payload, org) || org.SignedUnix <= 0 {
		return nil, ErrInvalid
	}
	key, err := orgca.Verify(envelope.Certificate, org.Authorities, at)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if !ed25519.Verify(key, message(envelope.Payload), envelope.Signature) {
		return nil, ErrInvalid
	}
	f := &File{Organization: org, Certificate: envelope.Certificate, Fingerprint: sha256.Sum256(raw)}
	if org.Mdm != nil {
		if err := checkMDM(org.Mdm, now); err != nil {
			return nil, err
		}
	}
	// The export of an administrator, without an MDM only: with one, the
	// configurations are its own.
	if len(org.ExportManifest) != 0 && (len(org.ExportManifest) != sha256.Size || org.Mdm != nil) {
		return nil, ErrInvalid
	}
	if len(org.AdministratorCode) != 0 && (len(org.AdministratorCode) != administratorCodeSize || org.Mdm != nil) {
		return nil, ErrInvalid
	}
	if org.Plan != nil && !validPlan(org.Plan) {
		return nil, ErrInvalid
	}
	return f, nil
}

// MaxAhead is how far past the clock of the computer a file taken in may
// be dated, for the clocks of the organization and of the computer to
// differ a little.
const MaxAhead = 24 * time.Hour

// Accept is Read for a file taken in, at the installation, from a key or
// for an enrollment: its certificate and its CA valid at now, by the clock
// of the computer, never an exception (ARCHITECTURE.md 6.0, « Heure »);
// dated besides no later than now plus MaxAhead, since a file dated far
// ahead would stop every file after it (Continues). A file kept, read
// again, is not held to them, the clock of the computer possibly moved
// back since, and its certificate expiring after it was taken in. No
// revocation list is known before the MDM gives one.
func Accept(raw []byte, now time.Time) (*File, error) {
	f, err := read(raw, now, orgca.At{Now: now})
	if err != nil {
		return nil, err
	}
	if f.SignedUnix > now.Add(MaxAhead).Unix() {
		return nil, ErrInvalid
	}
	return f, nil
}

func checkMDM(m *enrollmentv1.Mdm, now time.Time) error {
	origin, err := url.Parse(m.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Opaque != "" || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		origin.String() != m.Origin {
		return ErrInvalid
	}
	for _, key := range [][]byte{m.EncryptionKey, m.ExchangeKey} {
		if _, err := KEM.NewPublicKey(key); err != nil {
			return ErrInvalid
		}
	}
	if bytes.Equal(m.EncryptionKey, m.ExchangeKey) {
		return ErrInvalid
	}
	ca, err := x509.ParseCertificate(m.TlsAuthorityDer)
	if err != nil || !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!now.IsZero() && (now.Before(ca.NotBefore) || !now.Before(ca.NotAfter)) {
		return ErrInvalid
	}
	return nil
}

// Continues tells whether f may take the place of prev, the file sealed in
// an ISO or the one the installation left (ARCHITECTURE.md 6.0): signed by
// a key that a CA prev names certifies, and not older. A key replaced, or
// a CA, is so followed: a new CA comes in a file signed by a key of the
// former, which names both, before one signed by a key of the new.
func (f *File) Continues(prev *File) bool {
	return f.SignedUnix >= prev.SignedUnix && orgca.Certifies(prev.Authorities, f.Certificate)
}

// Follows tells why f, taken in by Accept, may not take the place of the
// file a computer keeps, signed at signed (Unix seconds), on a computer
// that knows the CAs known, those of the file it keeps or, with an MDM, of
// its anchor (ARCHITECTURE.md 6.0, « Autorités »): its key certified by one
// of them, valid at at.Now and not revoked by at.Lists (ErrOtherOrganization
// for a key no CA known certifies, orgca.ErrExpired or orgca.ErrRevoked
// wrapped in ErrInvalid otherwise), and f not older than the file kept, by
// its date of signature (ErrOlder). A new CA comes so in two files: one
// signed under the former, which names both, then one signed under the
// new; a file signed under the new alone, the first skipped, is refused as
// of another organization.
func (f *File) Follows(known [][]byte, signed int64, at orgca.At) error {
	if _, err := orgca.Verify(f.Certificate, known, at); err != nil {
		if errors.Is(err, orgca.ErrUnknownAuthority) {
			return ErrOtherOrganization
		}
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if f.SignedUnix < signed {
		return ErrOlder
	}
	return nil
}

// Sign makes the file of org, dated now, signed by signer, which one of
// org's authorities certifies. The result is checked by Accept at now.
func Sign(org *enrollmentv1.Organization, signer orgca.Signer, now time.Time) ([]byte, error) {
	if signer.Check() != nil {
		return nil, ErrInvalid
	}
	org.SignedUnix = now.Unix()
	payload, err := encoding.Marshal(org)
	if err != nil {
		return nil, err
	}
	raw, err := encoding.Marshal(&enrollmentv1.OrganizationFile{
		Payload: payload, Signature: ed25519.Sign(signer.Key, message(payload)), Certificate: signer.Certificate,
	})
	if err != nil {
		return nil, err
	}
	if _, err := Accept(raw, now); err != nil {
		return nil, err
	}
	return raw, nil
}

// The print of an initial administrator code: a random salt, then the
// Argon2id of the code under it, with the parameters of the administrator
// code (agent/internal/admin). Whoever reads the file can search it offline,
// slowed by Argon2id alone: a long code, changed after the computer is
// handed over (ARCHITECTURE.md 8.6).
const (
	MinAdministratorCode  = 16
	maxAdministratorCode  = 256
	codeSalt              = 16
	codeHash              = 32
	codeTime              = 3
	codeMemory            = 64 << 10
	administratorCodeSize = codeSalt + codeHash
)

// AdministratorCodePrint gives the print of code, at least
// MinAdministratorCode characters.
func AdministratorCodePrint(code string) ([]byte, error) {
	if !utf8.ValidString(code) || utf8.RuneCountInString(code) < MinAdministratorCode || len(code) > maxAdministratorCode {
		return nil, ErrInvalid
	}
	salt := make([]byte, codeSalt)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return append(salt, argon2.IDKey([]byte(code), salt, codeTime, codeMemory, 1, codeHash)...), nil
}

// AdministratorCodeMatches tells whether code is the one of print.
func AdministratorCodeMatches(print []byte, code string) bool {
	if len(print) != administratorCodeSize || len(code) > maxAdministratorCode || !utf8.ValidString(code) {
		return false
	}
	sum := argon2.IDKey([]byte(code), print[:codeSalt], codeTime, codeMemory, 1, codeHash)
	return subtle.ConstantTimeCompare(sum, print[codeSalt:]) == 1
}

func message(payload []byte) []byte { return append([]byte(domain), payload...) }

// canonical decodes raw into value strictly: no unknown field, in the
// messages it holds either (contracts/strict), and the deterministic
// encoding of value is raw itself.
func canonical(raw []byte, value proto.Message) bool {
	if err := strict.Unmarshal(raw, value); err != nil {
		return false
	}
	again, err := encoding.Marshal(value)
	return err == nil && bytes.Equal(again, raw)
}
