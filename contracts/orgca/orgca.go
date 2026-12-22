// Package orgca checks the keys an organization signs with
// (ARCHITECTURE.md 6.0, « Autorités »): its certificate authorities (CA),
// X.509 in Ed25519, which its organization file names and which stay
// offline, certify the signing key of its MDM; that key signs the
// organization file, the responses of enrollment, the configurations and
// the policies, each carrying the certificate of its key. A certificate is
// checked here, with crypto/x509, up to a CA named: one level, Ed25519
// alone, the key for signing alone, valid at the time of the computer,
// not revoked by the list (CRL) of its CA that the computer keeps, the
// most recent by its number, never an older one.
//
// Certificates and lists come from outside (a key, the MDM): bounded and
// decoded strictly before anything is trusted.
package orgca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

const (
	// MaxCertificate bounds a certificate, in DER: an Ed25519 one holds in
	// less than a kibibyte.
	MaxCertificate = 4 << 10
	// MaxAuthorities bounds the CAs an organization file names: more than
	// one only while it changes of CA.
	MaxAuthorities = 4
	// MaxRevocationList bounds a list, in DER.
	MaxRevocationList = 64 << 10
	// MaxRevocationLists bounds the lists given at once.
	MaxRevocationLists = 2 * MaxAuthorities
	// maxNumber bounds the number of a list, 20 octets (RFC 5280, 5.2.3).
	maxNumber = 159
)

var (
	// ErrInvalid refuses a certificate or a list: malformed, of another
	// algorithm or usage, or not certified by a CA named.
	ErrInvalid = errors.New("certificat de l’organisation invalide")
	// ErrUnknownAuthority: certified by no CA the organization names.
	ErrUnknownAuthority = fmt.Errorf("%w : autorité inconnue", ErrInvalid)
	// ErrExpired: the certificate, or its CA, is not valid at the time of
	// the computer.
	ErrExpired = fmt.Errorf("%w : expiré ou pas encore valable", ErrInvalid)
	// ErrRevoked: the list of its CA revokes the certificate.
	ErrRevoked = fmt.Errorf("%w : révoqué", ErrInvalid)
)

// authorityUsage and signingUsage are the only usages a CA and a signing
// key may have.
const (
	authorityUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	signingUsage   = x509.KeyUsageDigitalSignature
)

// ParseAuthority reads der, a CA an organization names: bounded, Ed25519,
// self-signed, a CA that certifies keys and signs lists alone, without a
// CA below it (one level), without a critical extension crypto/x509 does
// not know. Its dates are checked by Verify, at the time of the computer.
func ParseAuthority(der []byte) (*x509.Certificate, error) {
	c, err := parse(der)
	if err != nil {
		return nil, err
	}
	if !c.BasicConstraintsValid || !c.IsCA || c.MaxPathLen != 0 || !c.MaxPathLenZero || c.KeyUsage != authorityUsage ||
		len(c.ExtKeyUsage) != 0 || len(c.UnknownExtKeyUsage) != 0 || len(c.SubjectKeyId) == 0 ||
		!bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return nil, ErrInvalid
	}
	return c, nil
}

// ParseAuthorities reads the CAs an organization file names: one at
// least, MaxAuthorities at most, each once (by its key).
func ParseAuthorities(ders [][]byte) ([]*x509.Certificate, error) {
	if len(ders) == 0 || len(ders) > MaxAuthorities {
		return nil, ErrInvalid
	}
	out := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		c, err := ParseAuthority(der)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(o *x509.Certificate) bool { return keyOf(o).Equal(keyOf(c)) }) {
			return nil, ErrInvalid
		}
		out = append(out, c)
	}
	return out, nil
}

// ParseSigning reads der, the certificate of a signing key: bounded,
// Ed25519, not a CA, for signing alone, without an extended usage (a TLS
// certificate is not one) nor a critical extension crypto/x509 does not
// know. Who certified it is checked by Verify.
func ParseSigning(der []byte) (*x509.Certificate, error) {
	c, err := parse(der)
	if err != nil {
		return nil, err
	}
	if c.IsCA || c.KeyUsage != signingUsage || len(c.ExtKeyUsage) != 0 || len(c.UnknownExtKeyUsage) != 0 ||
		c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > maxNumber {
		return nil, ErrInvalid
	}
	return c, nil
}

func parse(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 || len(der) > MaxCertificate {
		return nil, ErrInvalid
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || c.Version != 3 || c.PublicKeyAlgorithm != x509.Ed25519 || c.SignatureAlgorithm != x509.PureEd25519 ||
		len(c.UnhandledCriticalExtensions) != 0 {
		return nil, ErrInvalid
	}
	if _, ok := c.PublicKey.(ed25519.PublicKey); !ok {
		return nil, ErrInvalid
	}
	return c, nil
}

func keyOf(c *x509.Certificate) ed25519.PublicKey { return c.PublicKey.(ed25519.PublicKey) }

// At is when, and against which lists, a certificate is checked. On
// receipt of a document: the clock of the computer (6.0, « Heure »), never
// an exception, and the lists it keeps with those that came with it. A
// document kept since its receipt, read again (Kept): its chain alone, its
// dates and revocation having been checked when it came, so that the
// computer does not lose, at a start, what it applied.
type At struct {
	// Now, zero, does not check the dates.
	Now time.Time
	// Lists, nil, does not check the revocation.
	Lists *Lists
}

// Kept checks the chain alone, for a document checked on receipt.
var Kept = At{}

// Verify checks leaf, the certificate of a signing key: certified by one
// of authorities, the CAs an organization file names, both valid at
// at.Now and not revoked by at.Lists. It gives its key.
func Verify(leaf []byte, authorities [][]byte, at At) (ed25519.PublicKey, error) {
	cas, err := ParseAuthorities(authorities)
	if err != nil {
		return nil, err
	}
	c, err := ParseSigning(leaf)
	if err != nil {
		return nil, err
	}
	ca := issuer(c, cas)
	if ca == nil {
		return nil, ErrUnknownAuthority
	}
	if !at.Now.IsZero() && (!valid(ca, at.Now) || !valid(c, at.Now)) {
		return nil, ErrExpired
	}
	if at.Lists != nil && at.Lists.revokes(ca, c) {
		return nil, ErrRevoked
	}
	return keyOf(c), nil
}

// Certifies tells whether one of authorities certifies leaf, its dates and
// revocation aside: a file that takes the place of another must be signed
// by a key that a CA of the other certifies (orgfile.File.Continues).
func Certifies(authorities [][]byte, leaf []byte) bool {
	_, err := Verify(leaf, authorities, Kept)
	return err == nil
}

func issuer(c *x509.Certificate, cas []*x509.Certificate) *x509.Certificate {
	for _, ca := range cas {
		if bytes.Equal(c.RawIssuer, ca.RawSubject) && c.CheckSignatureFrom(ca) == nil {
			return ca
		}
	}
	return nil
}

func valid(c *x509.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore) && !now.After(c.NotAfter)
}

// Signer is a signing key with its certificate, as a document carries it.
type Signer struct {
	Key         ed25519.PrivateKey
	Certificate []byte
}

// Check tells whether s is a signing key certified for its key.
func (s Signer) Check() error {
	c, err := ParseSigning(s.Certificate)
	if err != nil || len(s.Key) != ed25519.PrivateKeySize || !keyOf(c).Equal(s.Key.Public()) {
		return ErrInvalid
	}
	return nil
}

// Authority is a CA of an organization, its key with it: kept offline,
// never on a computer it prepares (osixia-atoll-org).
type Authority struct {
	Key         ed25519.PrivateKey
	Certificate []byte
}

// NewAuthority makes a CA named name, valid from notBefore to notAfter.
func NewAuthority(name string, notBefore, notAfter time.Time) (Authority, error) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Authority{}, err
	}
	serial, err := newSerial()
	if err != nil {
		return Authority{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              authorityUsage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		return Authority{}, err
	}
	if _, err := ParseAuthority(der); err != nil {
		return Authority{}, err
	}
	return Authority{Key: key, Certificate: der}, nil
}

// Check tells whether a is a CA for its key.
func (a Authority) Check() (*x509.Certificate, error) {
	ca, err := ParseAuthority(a.Certificate)
	if err != nil || len(a.Key) != ed25519.PrivateKeySize || !keyOf(ca).Equal(a.Key.Public()) {
		return nil, ErrInvalid
	}
	return ca, nil
}

// Certify certifies public, a signing key named name, valid from notBefore
// to notAfter, within the dates of the CA.
func (a Authority) Certify(public ed25519.PublicKey, name string, notBefore, notAfter time.Time) ([]byte, error) {
	ca, err := a.Check()
	if err != nil {
		return nil, err
	}
	if len(public) != ed25519.PublicKeySize || notBefore.Before(ca.NotBefore) || notAfter.After(ca.NotAfter) || !notAfter.After(notBefore) {
		return nil, ErrInvalid
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              signingUsage,
		BasicConstraintsValid: true,
	}, ca, public, a.Key)
	if err != nil {
		return nil, err
	}
	if !Certifies([][]byte{a.Certificate}, der) {
		return nil, ErrInvalid
	}
	return der, nil
}

// NewSigner makes a signing key named name, certified by a from notBefore
// to notAfter.
func (a Authority) NewSigner(name string, notBefore, notAfter time.Time) (Signer, error) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Signer{}, err
	}
	der, err := a.Certify(public, name, notBefore, notAfter)
	if err != nil {
		return Signer{}, err
	}
	return Signer{Key: key, Certificate: der}, nil
}

// Revoke signs the list of a numbered number, dated now, that revokes
// the certificates revoked, by their serial numbers. A list replaces the
// former whole: it names every certificate still revoked, and its number
// is higher, or the computers keep the former.
func (a Authority) Revoke(number *big.Int, revoked []*big.Int, now time.Time) ([]byte, error) {
	ca, err := a.Check()
	if err != nil {
		return nil, err
	}
	if number == nil || number.Sign() <= 0 || number.BitLen() > maxNumber {
		return nil, ErrInvalid
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, serial := range revoked {
		if serial == nil || serial.Sign() <= 0 || serial.BitLen() > maxNumber {
			return nil, ErrInvalid
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: now})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    number,
		ThisUpdate:                now,
		NextUpdate:                now.AddDate(1, 0, 0),
		RevokedCertificateEntries: entries,
	}, ca, a.Key)
	if err != nil {
		return nil, err
	}
	if _, err := parseList(der, ca); err != nil {
		return nil, err
	}
	return der, nil
}

// SerialNumber is the serial number of a certificate, which a list names
// to revoke it.
func SerialNumber(der []byte) (*big.Int, error) {
	c, err := ParseSigning(der)
	if err != nil {
		return nil, err
	}
	return c.SerialNumber, nil
}

func newSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return serial.Add(serial, big.NewInt(1)), nil
}

// Revoked reads der, a list a signed: its number and the serial numbers it
// revokes, for the next list to name them still, at a higher number.
func (a Authority) Revoked(der []byte) (*big.Int, []*big.Int, error) {
	ca, err := a.Check()
	if err != nil {
		return nil, nil, err
	}
	if _, err := parseList(der, ca); err != nil {
		return nil, nil, err
	}
	l, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	serials := make([]*big.Int, 0, len(l.RevokedCertificateEntries))
	for _, e := range l.RevokedCertificateEntries {
		serials = append(serials, e.SerialNumber)
	}
	return l.Number, serials, nil
}
