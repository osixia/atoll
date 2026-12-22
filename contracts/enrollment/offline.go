// Package enrollment implements the signed artifacts exchanged by an
// unregistered computer and its MDM (ARCHITECTURE.md 6.0, « Inscription
// hors ligne par clé USB »): the request the computer writes on a key and
// the response its MDM gives back. Both come from outside: bounded, decoded
// strictly, their signature checked before use. The MDM imports this
// package to check a request and sign its response.
package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
	"google.golang.org/protobuf/proto"
)

const (
	OrganizationExtension = orgfile.Extension
	RequestExtension      = ".atollreq"
	ResponseExtension     = ".atollrsp"
	MaxRequest            = 4 << 10
	MaxConfiguration      = 1 << 20
	MaxResponse           = MaxConfiguration + 4<<10
	// MaxValidity bounds a request, and so its response.
	MaxValidity    = 7 * 24 * time.Hour
	requestDomain  = "osixia-atoll enrollment request v1\x00"
	responseDomain = "osixia-atoll enrollment response v1\x00"
)

// ErrInvalid refuses an artifact: its reason is never told, the key it came
// from being untrusted.
var ErrInvalid = errors.New("fichier d’inscription invalide")

var (
	errArtifact = ErrInvalid
	encoding    = proto.MarshalOptions{Deterministic: true}
	kem         = orgfile.KEM
	kdf         = hpke.HKDFSHA256()
	aead        = hpke.AES256GCM()
)

// NewRequest binds both public keys to this organization's exact bootstrap
// file. The caller retains the signed request and both private keys locally.
func NewRequest(organization [sha256.Size]byte, signing ed25519.PrivateKey, encryption hpke.PublicKey, now, expires time.Time) ([]byte, error) {
	if len(signing) != ed25519.PrivateKeySize || encryption == nil || encryption.KEM() != kem {
		return nil, errArtifact
	}
	req := &enrollmentv1.EnrollmentRequest{
		OrganizationFingerprint: organization[:],
		Nonce:                   make([]byte, sha256.Size),
		DeviceSigningKey:        signing.Public().(ed25519.PublicKey),
		DeviceEncryptionKey:     encryption.Bytes(),
		ExpiresUnix:             expires.Unix(),
	}
	if !validUntil(req.ExpiresUnix, now) {
		return nil, errArtifact
	}
	if _, err := rand.Read(req.Nonce); err != nil {
		return nil, err
	}
	return sign(req, signing, requestDomain)
}

// VerifyRequest checks the self-signature and organization binding. Approval
// of the verified request is a separate MDM operation.
func VerifyRequest(raw []byte, organization [sha256.Size]byte, now time.Time) (*enrollmentv1.EnrollmentRequest, error) {
	req := new(enrollmentv1.EnrollmentRequest)
	envelope, err := decode(raw, MaxRequest, req)
	if err != nil || len(req.DeviceSigningKey) != ed25519.PublicKeySize || len(req.Nonce) != sha256.Size ||
		!bytes.Equal(req.OrganizationFingerprint, organization[:]) || !validUntil(req.ExpiresUnix, now) {
		return nil, errArtifact
	}
	if _, err := kem.NewPublicKey(req.DeviceEncryptionKey); err != nil ||
		!ed25519.Verify(req.DeviceSigningKey, message(requestDomain, envelope.Payload), envelope.Signature) {
		return nil, errArtifact
	}
	return req, nil
}

// NewResponse is called only after approval and inventory allocation, with
// config made by NewConfiguration. The caller persists this exact response
// to make delivery retries idempotent.
func NewResponse(rawRequest []byte, organization [sha256.Size]byte, mdm ed25519.PrivateKey, revision uint64, inventory string, config []byte, now, expires time.Time) ([]byte, error) {
	req, err := VerifyRequest(rawRequest, organization, now)
	if err != nil || len(mdm) != ed25519.PrivateKeySize || len(config) == 0 || len(config) > MaxConfiguration ||
		revision == 0 || !validInventory(inventory) || !validUntil(expires.Unix(), now) || expires.Unix() > req.ExpiresUnix {
		return nil, errArtifact
	}
	// What the computer will refuse is not signed.
	if _, err := ReadConfiguration(config, mdm.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	public, err := kem.NewPublicKey(req.DeviceEncryptionKey)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(rawRequest)
	sealed, err := hpke.Seal(public, kdf, aead, message(responseDomain, digest[:]), config)
	if err != nil {
		return nil, err
	}
	return sign(&enrollmentv1.EnrollmentResponse{
		RequestDigest: digest[:], Revision: revision, InventoryId: inventory,
		ExpiresUnix: expires.Unix(), EncryptedConfiguration: sealed,
	}, mdm, responseDomain)
}

// OpenResponse verifies an MDM reply against the outstanding local request
// and last applied revision before it decrypts the initial configuration,
// which ReadConfiguration then reads.
func OpenResponse(raw, rawRequest []byte, organization [sha256.Size]byte, mdm ed25519.PublicKey, device hpke.PrivateKey, applied uint64, now time.Time) (*enrollmentv1.EnrollmentResponse, []byte, error) {
	req, err := VerifyRequest(rawRequest, organization, now)
	if err != nil || len(mdm) != ed25519.PublicKeySize || device == nil || device.KEM() != kem ||
		!bytes.Equal(req.DeviceEncryptionKey, device.PublicKey().Bytes()) {
		return nil, nil, errArtifact
	}
	resp := new(enrollmentv1.EnrollmentResponse)
	envelope, err := decode(raw, MaxResponse, resp)
	digest := sha256.Sum256(rawRequest)
	if err != nil || !bytes.Equal(resp.RequestDigest, digest[:]) || resp.Revision <= applied ||
		!validInventory(resp.InventoryId) || !validUntil(resp.ExpiresUnix, now) || resp.ExpiresUnix > req.ExpiresUnix ||
		!ed25519.Verify(mdm, message(responseDomain, envelope.Payload), envelope.Signature) {
		return nil, nil, errArtifact
	}
	config, err := hpke.Open(device, kdf, aead, message(responseDomain, digest[:]), resp.EncryptedConfiguration)
	if err != nil || len(config) == 0 || len(config) > MaxConfiguration {
		clear(config)
		return nil, nil, errArtifact
	}
	return resp, config, nil
}

// ValidInventory tells whether id may be an inventory identifier: given by
// the MDM, shown to people, never a proof.
func ValidInventory(id string) bool { return validInventory(id) }

func validInventory(id string) bool {
	return id != "" && len(id) <= 128 && utf8.ValidString(id) && !strings.ContainsFunc(id, unicode.IsControl)
}

func validUntil(expires int64, now time.Time) bool {
	t := time.Unix(expires, 0)
	return t.After(now) && !t.After(now.Add(MaxValidity))
}

func message(domain string, payload []byte) []byte {
	return append([]byte(domain), payload...)
}

func sign(payload proto.Message, key ed25519.PrivateKey, domain string) ([]byte, error) {
	raw, err := encoding.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return encoding.Marshal(&enrollmentv1.SignedEnrollment{
		Payload: raw, Signature: ed25519.Sign(key, message(domain, raw)),
	})
}

func decode(raw []byte, limit int, payload proto.Message) (*enrollmentv1.SignedEnrollment, error) {
	envelope := new(enrollmentv1.SignedEnrollment)
	if len(raw) > limit || !canonical(raw, envelope) || len(envelope.Signature) != ed25519.SignatureSize ||
		!canonical(envelope.Payload, payload) {
		return nil, errArtifact
	}
	return envelope, nil
}

// Canonical decodes raw into value strictly: no unknown field, and the
// deterministic encoding of value is raw itself.
func Canonical(raw []byte, value proto.Message) bool { return canonical(raw, value) }

func canonical(raw []byte, value proto.Message) bool {
	if err := proto.Unmarshal(raw, value); err != nil || len(value.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	canonical, err := encoding.Marshal(value)
	return err == nil && bytes.Equal(canonical, raw)
}
