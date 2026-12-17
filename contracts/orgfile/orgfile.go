// Package orgfile reads, checks and signs the organization file
// (ARCHITECTURE.md 6.0, « Fichier d’organisation »), with or without an MDM.
// It comes from a USB key or an ISO: untrusted, decoded strictly, bounded,
// its signature checked before anything else is read.
package orgfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/url"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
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
	encoding   = proto.MarshalOptions{Deterministic: true}
)

// KEM is the encryption of what a computer sends its MDM.
var KEM = hpke.MLKEM768X25519()

// File is a checked organization file.
type File struct {
	*enrollmentv1.Organization
	// FormerSigningKey is set for a change of key, its signature checked.
	FormerSigningKey ed25519.PublicKey
	// Fingerprint is the SHA-256 of the file as it came.
	Fingerprint [sha256.Size]byte
}

// Read checks raw: canonical encodings, the signature by the key it
// carries, and the former one's if any; the MDM, if any, at now (its TLS
// authority valid); the print of the export it designates, if any, without
// an MDM. The export itself is checked against it where it is kept.
func Read(raw []byte, now time.Time) (*File, error) {
	if len(raw) > Max {
		return nil, ErrInvalid
	}
	envelope := new(enrollmentv1.OrganizationFile)
	org := new(enrollmentv1.Organization)
	if !canonical(raw, envelope) || !canonical(envelope.Payload, org) || len(org.SigningKey) != ed25519.PublicKeySize || org.SignedUnix <= 0 ||
		!ed25519.Verify(org.SigningKey, message(envelope.Payload), envelope.Signature) {
		return nil, ErrInvalid
	}
	f := &File{Organization: org, Fingerprint: sha256.Sum256(raw)}
	if len(envelope.FormerSigningKey) != 0 || len(envelope.FormerSignature) != 0 {
		if len(envelope.FormerSigningKey) != ed25519.PublicKeySize || bytes.Equal(envelope.FormerSigningKey, org.SigningKey) ||
			!ed25519.Verify(envelope.FormerSigningKey, message(envelope.Payload), envelope.FormerSignature) {
			return nil, ErrInvalid
		}
		f.FormerSigningKey = envelope.FormerSigningKey
	}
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
	return f, nil
}

func checkMDM(m *enrollmentv1.Mdm, now time.Time) error {
	origin, err := url.Parse(m.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Opaque != "" || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		origin.String() != m.Origin {
		return ErrInvalid
	}
	if _, err := KEM.NewPublicKey(m.EncryptionKey); err != nil {
		return ErrInvalid
	}
	ca, err := x509.ParseCertificate(m.TlsAuthorityDer)
	if err != nil || !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return ErrInvalid
	}
	return nil
}

// Continues tells whether f may take the place of prev, the file sealed in
// an ISO or the one the installation left (ARCHITECTURE.md 6.0): signed by
// its key, or by a new key that its key signed too, and not older. One
// change of key only: after two, a new ISO.
func (f *File) Continues(prev *File) bool {
	return f.SignedUnix >= prev.SignedUnix && (bytes.Equal(f.SigningKey, prev.SigningKey) ||
		(f.FormerSigningKey != nil && bytes.Equal(f.FormerSigningKey, prev.SigningKey)))
}

// Sign makes the file of org, dated now, signed by key, which must be
// org's, and by former for a change of key (nil otherwise). The result is
// checked by Read.
func Sign(org *enrollmentv1.Organization, key, former ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key.Public().(ed25519.PublicKey), org.SigningKey) {
		return nil, ErrInvalid
	}
	org.SignedUnix = now.Unix()
	payload, err := encoding.Marshal(org)
	if err != nil {
		return nil, err
	}
	envelope := &enrollmentv1.OrganizationFile{Payload: payload, Signature: ed25519.Sign(key, message(payload))}
	if former != nil {
		if len(former) != ed25519.PrivateKeySize {
			return nil, ErrInvalid
		}
		envelope.FormerSigningKey = former.Public().(ed25519.PublicKey)
		envelope.FormerSignature = ed25519.Sign(former, message(payload))
	}
	raw, err := encoding.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	if _, err := Read(raw, now); err != nil {
		return nil, err
	}
	return raw, nil
}

func message(payload []byte) []byte { return append([]byte(domain), payload...) }

func canonical(raw []byte, value proto.Message) bool {
	if err := proto.Unmarshal(raw, value); err != nil || len(value.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	again, err := encoding.Marshal(value)
	return err == nil && bytes.Equal(again, raw)
}
