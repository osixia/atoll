// Package enrollment implements the signed artifacts exchanged by an
// unregistered computer and its MDM (ARCHITECTURE.md 6.0, « Inscription
// hors ligne par clé USB »): the request the computer writes on a key and
// the response its MDM gives back. Both come from outside: bounded, decoded
// strictly, their signature checked before use. The MDM imports this
// package to check a request and sign its response.
package enrollment

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

const (
	OrganizationExtension = orgfile.Extension
	RequestExtension      = ".atollreq"
	ResponseExtension     = ".atollrsp"
	MaxRequest            = 4 << 10
	MaxConfiguration      = 1 << 20
	// MaxResponse bounds a response: its configuration, the certificate of
	// the key that signs it and the revocation lists of the CAs of the
	// organization, one per CA.
	MaxResponse = MaxConfiguration + 4<<10 + orgca.MaxCertificate + orgca.MaxAuthorities*orgca.MaxRevocationList
	// MaxValidity bounds a request, and so its response.
	MaxValidity    = 7 * 24 * time.Hour
	requestDomain  = "osixia-atoll enrollment request v1\x00"
	responseDomain = "osixia-atoll enrollment response v1\x00"
)

// ErrInvalid refuses an artifact: its reason is never told, the key it came
// from being untrusted.
var ErrInvalid = errors.New("fichier d’inscription invalide")

// ErrInstallation refuses to answer a request that does not say it comes
// from our ISO: an MDM manages no other computer (ARCHITECTURE.md 2.1,
// « Gestion par un MDM »).
var ErrInstallation = errors.New("cette demande ne vient pas d’un ordinateur installé avec l’ISO d’Osixia Atoll, les seuls qu’un MDM gère")

var (
	errArtifact = ErrInvalid
	encoding    = proto.MarshalOptions{Deterministic: true}
	kem         = orgfile.KEM
	kdf         = hpke.HKDFSHA256()
	aead        = hpke.AES256GCM()
)

// NewRequest binds both public keys to this organization's exact bootstrap
// file. signing is the ECDSA P-256 key of the device, kept as storage says:
// in its TPM, or in software without one (ARCHITECTURE.md 6.1). facts is
// what the computer says of itself, signed with the rest; nil, nothing
// known. The caller retains the signed request and both private keys
// locally.
func NewRequest(organization [sha256.Size]byte, signing crypto.Signer, storage enrollmentv1.DeviceKeyStorage, encryption hpke.PublicKey, facts *enrollmentv1.DeviceFacts, now, expires time.Time) ([]byte, error) {
	public, ok := signing.Public().(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() || !validStorage(storage) || encryption == nil || encryption.KEM() != kem {
		return nil, errArtifact
	}
	declared, ok := checkFacts(facts)
	if !ok {
		return nil, errArtifact
	}
	point, err := public.Bytes()
	if err != nil {
		return nil, errArtifact
	}
	req := &enrollmentv1.EnrollmentRequest{
		OrganizationFingerprint: organization[:],
		Nonce:                   make([]byte, sha256.Size),
		DeviceSigningKey:        point,
		DeviceEncryptionKey:     encryption.Bytes(),
		ExpiresUnix:             expires.Unix(),
		DeviceKeyStorage:        storage,
		Facts:                   declared,
	}
	if !validUntil(req.ExpiresUnix, now) {
		return nil, errArtifact
	}
	if _, err := rand.Read(req.Nonce); err != nil {
		return nil, err
	}
	payload, err := encoding.Marshal(req)
	if err != nil {
		return nil, err
	}
	signature, err := signDevice(signing, public, message(requestDomain, payload))
	if err != nil {
		return nil, err
	}
	raw, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload, Signature: signature})
	if err != nil {
		return nil, err
	}
	// What its MDM would refuse is not written.
	if len(raw) > MaxRequest {
		return nil, errArtifact
	}
	return raw, nil
}

// VerifyRequest checks the self-signature and organization binding, and
// what the computer says of itself (facts): bounded, printable, known
// values only, empty when it does not know. Approval of the verified
// request is a separate MDM operation; it may refuse a key the request
// says is kept in software, or a computer that says it has no
// strengthened chain: declarations, never proofs. One that does not say it
// comes from our ISO, NewResponse refuses.
func VerifyRequest(raw []byte, organization [sha256.Size]byte, now time.Time) (*enrollmentv1.EnrollmentRequest, error) {
	req := new(enrollmentv1.EnrollmentRequest)
	envelope, err := decode(raw, MaxRequest, req)
	if err != nil || len(req.Nonce) != sha256.Size || !validStorage(req.DeviceKeyStorage) || !validFacts(req.Facts) ||
		!bytes.Equal(req.OrganizationFingerprint, organization[:]) || !validUntil(req.ExpiresUnix, now) {
		return nil, errArtifact
	}
	device, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), req.DeviceSigningKey)
	if err != nil {
		return nil, errArtifact
	}
	if _, err := kem.NewPublicKey(req.DeviceEncryptionKey); err != nil ||
		!verifyDevice(device, message(requestDomain, envelope.Payload), envelope.Signature) {
		return nil, errArtifact
	}
	return req, nil
}

func validStorage(storage enrollmentv1.DeviceKeyStorage) bool {
	return storage == enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_TPM ||
		storage == enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_SOFTWARE
}

// deviceSignatureSize is r and s of ECDSA P-256, 32 bytes each: as long as
// an Ed25519 signature, so one envelope bounds both.
const deviceSignatureSize = 64

var halfOrder = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// signDevice signs the SHA-256 of msg with the device key, which the TPM
// may hold, and gives r and s at a fixed length, s in the lower half of
// the order: a relay cannot make another valid encoding of the same
// request. The signature is checked before use, a TPM being able to fail.
func signDevice(signing crypto.Signer, public *ecdsa.PublicKey, msg []byte) ([]byte, error) {
	digest := sha256.Sum256(msg)
	der, err := signing.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil {
		return nil, errArtifact
	}
	if sig.S.Cmp(halfOrder) > 0 {
		sig.S.Sub(elliptic.P256().Params().N, sig.S)
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 {
		return nil, errArtifact
	}
	out := make([]byte, deviceSignatureSize)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	if !verifyDevice(public, msg, out) {
		return nil, errArtifact
	}
	return out, nil
}

func verifyDevice(public *ecdsa.PublicKey, msg, signature []byte) bool {
	if len(signature) != deviceSignatureSize {
		return false
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if s.Cmp(halfOrder) > 0 {
		return false
	}
	digest := sha256.Sum256(msg)
	return ecdsa.Verify(public, digest[:], r, s)
}

// NewResponse is called only after approval and inventory allocation, with
// config made by NewConfiguration, signed by signer, the key of the MDM,
// which one of authorities, the CAs of the organization file, certifies;
// lists, the revocation lists of those CAs, go with it, for the computer
// to keep. A request that does not say it comes from our ISO gets none
// (ErrInstallation). The caller persists this exact response to make
// delivery retries idempotent.
func NewResponse(rawRequest []byte, organization [sha256.Size]byte, signer orgca.Signer, authorities, lists [][]byte, revision uint64, inventory string, config []byte, now, expires time.Time) ([]byte, error) {
	req, err := VerifyRequest(rawRequest, organization, now)
	if err != nil || signer.Check() != nil || len(config) == 0 || len(config) > MaxConfiguration || len(lists) > orgca.MaxAuthorities ||
		revision == 0 || !validInventory(inventory) || !validUntil(expires.Unix(), now) || expires.Unix() > req.ExpiresUnix {
		return nil, errArtifact
	}
	if req.Facts.GetInstallation() != enrollmentv1.Installation_INSTALLATION_ISO {
		return nil, ErrInstallation
	}
	// What the computer will refuse is not signed.
	at, _, err := received(authorities, lists, now)
	if err != nil {
		return nil, err
	}
	if _, err := orgca.Verify(signer.Certificate, authorities, at); err != nil {
		return nil, err
	}
	if _, err := ReadConfiguration(config, authorities, at); err != nil {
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
	payload, err := encoding.Marshal(&enrollmentv1.EnrollmentResponse{
		RequestDigest: digest[:], Revision: revision, InventoryId: inventory,
		ExpiresUnix: expires.Unix(), EncryptedConfiguration: sealed,
	})
	if err != nil {
		return nil, err
	}
	return encoding.Marshal(&enrollmentv1.SignedEnrollment{
		Payload: payload, Signature: ed25519.Sign(signer.Key, message(responseDomain, payload)),
		Certificate: signer.Certificate, RevocationLists: lists,
	})
}

// received is when, and against which lists, a response is checked at
// now: the lists that come with it, malformed ones refusing it, those of
// another CA or repeated left out. It gives them as kept.
func received(authorities, lists [][]byte, now time.Time) (orgca.At, [][]byte, error) {
	if len(lists) > orgca.MaxAuthorities {
		return orgca.At{}, nil, errArtifact
	}
	merged, _, err := (*orgca.Lists)(nil).Merge(authorities, lists)
	if err != nil {
		return orgca.At{}, nil, fmt.Errorf("%w: %w", errArtifact, err)
	}
	return orgca.At{Now: now, Lists: merged}, merged.All(), nil
}

// verifyResponse checks the signature of a response by the key of the
// certificate it carries, which one of authorities certifies, at now,
// against the lists it brings: the lists, as the computer keeps them.
func verifyResponse(envelope *enrollmentv1.SignedEnrollment, authorities [][]byte, now time.Time) ([][]byte, error) {
	at, lists, err := received(authorities, envelope.RevocationLists, now)
	if err != nil {
		return nil, err
	}
	key, err := orgca.Verify(envelope.Certificate, authorities, at)
	if err != nil || !ed25519.Verify(key, message(responseDomain, envelope.Payload), envelope.Signature) {
		return nil, errArtifact
	}
	return lists, nil
}

// OpenResponse verifies an MDM reply against the outstanding local request
// and last applied revision before it decrypts the initial configuration,
// which ReadConfiguration then reads: signed by a key that one of
// authorities, the CAs of the organization file, certifies, valid at now
// and not revoked by the lists that come with it, which it gives, for the
// computer to keep and to check the documents of the configuration with.
func OpenResponse(raw, rawRequest []byte, organization [sha256.Size]byte, authorities [][]byte, device hpke.PrivateKey, applied uint64, now time.Time) (*enrollmentv1.EnrollmentResponse, []byte, [][]byte, error) {
	req, err := VerifyRequest(rawRequest, organization, now)
	if err != nil || device == nil || device.KEM() != kem ||
		!bytes.Equal(req.DeviceEncryptionKey, device.PublicKey().Bytes()) {
		return nil, nil, nil, errArtifact
	}
	resp := new(enrollmentv1.EnrollmentResponse)
	envelope, err := decode(raw, MaxResponse, resp)
	digest := sha256.Sum256(rawRequest)
	if err != nil || !bytes.Equal(resp.RequestDigest, digest[:]) || resp.Revision <= applied ||
		!validInventory(resp.InventoryId) || !validUntil(resp.ExpiresUnix, now) || resp.ExpiresUnix > req.ExpiresUnix {
		return nil, nil, nil, errArtifact
	}
	lists, err := verifyResponse(envelope, authorities, now)
	if err != nil {
		return nil, nil, nil, errArtifact
	}
	config, err := hpke.Open(device, kdf, aead, message(responseDomain, digest[:]), resp.EncryptedConfiguration)
	if err != nil || len(config) == 0 || len(config) > MaxConfiguration {
		clear(config)
		return nil, nil, nil, errArtifact
	}
	return resp, config, lists, nil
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

// decode reads an envelope strictly: a request carries no certificate nor
// list, a response its certificate, its lists bounded.
func decode(raw []byte, limit int, payload proto.Message) (*enrollmentv1.SignedEnrollment, error) {
	envelope := new(enrollmentv1.SignedEnrollment)
	_, response := payload.(*enrollmentv1.EnrollmentResponse)
	if len(raw) > limit || !canonical(raw, envelope) || len(envelope.Signature) != ed25519.SignatureSize ||
		!canonical(envelope.Payload, payload) ||
		response != (len(envelope.Certificate) != 0) || !response && len(envelope.RevocationLists) != 0 ||
		len(envelope.RevocationLists) > orgca.MaxAuthorities {
		return nil, errArtifact
	}
	return envelope, nil
}

// Canonical decodes raw into value strictly: no unknown field nor enum
// value, in the messages it holds either (contracts/strict), and the
// deterministic encoding of value is raw itself.
func Canonical(raw []byte, value proto.Message) bool { return canonical(raw, value) }

func canonical(raw []byte, value proto.Message) bool {
	if err := strict.Unmarshal(raw, value); err != nil {
		return false
	}
	canonical, err := encoding.Marshal(value)
	return err == nil && bytes.Equal(canonical, raw)
}
