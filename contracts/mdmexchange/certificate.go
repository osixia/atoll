package mdmexchange

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"time"

	"github.com/osixia/atoll/contracts/mdmexchange/wire"
)

const (
	// CertificateLife is how long a certificate of Certificate holds.
	CertificateLife = 10 * time.Minute
	// ClockMargin is how far the clocks of the computer and of the MDM may
	// be apart.
	ClockMargin = 5 * time.Minute
	// MaxCertificate bounds it.
	MaxCertificate = wire.MaxCertificate
)

// ErrClock refuses a certificate valid in all but its dates: the clock of
// the computer or that of the MDM is wrong.
var ErrClock = errors.New("l’heure de l’ordinateur et celle du MDM sont trop différentes")

// Certificate is osixia-atoll-agent making the TLS certificate of one
// exchange, for transport, the key osixia-atoll-fetch drew for it: signed by
// device, the key of the computer, for the MDM of l alone. The agent signs
// what it makes here, never bytes it was given.
func Certificate(l Link, device crypto.Signer, transport *ecdsa.PublicKey, now time.Time) ([]byte, error) {
	origin, err := url.Parse(l.Origin)
	if err != nil || !l.valid() || transport == nil || transport.Curve != elliptic.P256() {
		return nil, ErrInvalid
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	name := pkix.Name{CommonName: l.Computer}
	return x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, Subject: name, URIs: []*url.URL{origin}, NotBefore: now, NotAfter: now.Add(CertificateLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &x509.Certificate{Subject: name}, transport, device)
}

// CheckCertificate is the MDM reading der, that TLS checked the other end
// has the key of: the computer it is of and the address it was made for, of
// which key gives the key learned at the enrollment, nil for an unknown one
// or an address not its own. The computer still signs its message.
func CheckCertificate(der []byte, now time.Time, key func(Link) (*ecdsa.PublicKey, error)) (Link, error) {
	if len(der) > MaxCertificate {
		return Link{}, ErrInvalid
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || len(c.URIs) != 1 || c.IsCA || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(c.UnknownExtKeyUsage) != 0 || len(c.UnhandledCriticalExtensions) != 0 || c.NotAfter.Sub(c.NotBefore) != CertificateLife {
		return Link{}, ErrInvalid
	}
	l := Link{Origin: c.URIs[0].String(), Computer: c.Subject.CommonName}
	if !l.valid() {
		return Link{}, ErrInvalid
	}
	device, err := key(l)
	if err != nil {
		return Link{}, err
	}
	if device == nil || c.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		(&x509.Certificate{PublicKey: device, PublicKeyAlgorithm: x509.ECDSA}).CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return Link{}, ErrInvalid
	}
	if now.Before(c.NotBefore.Add(-ClockMargin)) || now.After(c.NotAfter.Add(ClockMargin)) {
		return Link{}, ErrClock
	}
	return l, nil
}
