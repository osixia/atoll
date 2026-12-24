package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The certificate of the computer for the enterprise networks that ask for
// one instead of an account (method tls, ARCHITECTURE.md 9.5, « Certificat
// de l’ordinateur »): public, of the one key of the computer for this use,
// which stays in its TPM. Given by its configuration (networkCertificate) or
// installed on the spot by its administrator, checked the same way.

// MaxNetworkCertificate bounds it, in DER, and maxNetworkCertificateFile the
// file or the text that gives it.
const (
	MaxNetworkCertificate     = 4 << 10
	maxNetworkCertificateFile = 16 << 10
	maxNetworkIdentity        = 253
)

var (
	errNetworkCertificate        = errors.New("Ce fichier n’est pas un certificat fait pour cet ordinateur. Donnez sa demande à qui gère le réseau, puis choisissez le certificat rendu.")
	errNetworkCertificateUse     = errors.New("Ce certificat ne permet pas à un ordinateur de se connecter à un réseau : demandez un certificat « client ».")
	errNetworkCertificateName    = errors.New("Ce certificat ne porte aucun nom : demandez-en un au nom de cet ordinateur.")
	errNetworkCertificateExpired = errors.New("Ce certificat n’est plus valable : demandez-en un nouveau à qui gère le réseau.")
	errNetworkCertificateEarly   = errors.New("Ce certificat n’est pas encore valable : vérifiez la date de cet ordinateur.")
)

// ReadNetworkCertificate reads data, one certificate in PEM or DER, and
// checks what does not depend on the computer nor on the date: an ECDSA
// P-256 key, the only kind its TPM signs with here, the use of a client, and
// a name to give the network.
func ReadNetworkCertificate(data []byte) (*x509.Certificate, error) {
	if len(data) == 0 || len(data) > maxNetworkCertificateFile {
		return nil, errNetworkCertificate
	}
	der := data
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errNetworkCertificate
		}
		der = block.Bytes
	}
	if len(der) > MaxNetworkCertificate {
		return nil, errNetworkCertificate
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errNetworkCertificate
	}
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() || c.IsCA {
		return nil, errNetworkCertificate
	}
	// Without any extended use, it serves for all.
	limited := len(c.ExtKeyUsage) > 0 || len(c.UnknownExtKeyUsage) > 0
	client := slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny)
	if limited && !client || c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errNetworkCertificateUse
	}
	if NetworkIdentity(c) == "" {
		return nil, errNetworkCertificateName
	}
	return c, nil
}

// NetworkIdentity is the name the computer gives the network with c: its
// first DNS name, else its first e-mail address, else its common name; empty
// without any that a network takes.
func NetworkIdentity(c *x509.Certificate) string {
	for _, name := range append(append(slices.Clone(c.DNSNames), c.EmailAddresses...), c.Subject.CommonName) {
		if strings.TrimSpace(name) != "" && len(name) <= maxNetworkIdentity && utf8.ValidString(name) && !strings.ContainsFunc(name, unicode.IsControl) {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// NetworkCertificateInForce tells why c does not hold at now, nil when it
// does.
func NetworkCertificateInForce(c *x509.Certificate, now time.Time) error {
	switch {
	case now.After(c.NotAfter):
		return errNetworkCertificateExpired
	case now.Before(c.NotBefore):
		return errNetworkCertificateEarly
	}
	return nil
}

// ErrNetworkCertificateExpired tells err the end of a certificate, from its
// start still to come.
func ErrNetworkCertificateExpired(err error) bool {
	return errors.Is(err, errNetworkCertificateExpired)
}

func (p Computer) validateNetworkCertificate() error {
	if p.NetworkCertificate == nil {
		return nil
	}
	text := p.NetworkCertificate.Value
	if len(text) > maxNetworkCertificateFile || !pemCert.MatchString(text) {
		return fmt.Errorf("certificat pour les réseaux d’entreprise : %w", errNetworkCertificate)
	}
	if _, err := ReadNetworkCertificate([]byte(text)); err != nil {
		return fmt.Errorf("certificat pour les réseaux d’entreprise : %w", err)
	}
	return nil
}

// NetworkCertificateNow is the certificate the configuration gives, in PEM,
// empty without one.
func (p Computer) NetworkCertificateNow() string {
	if p.NetworkCertificate == nil {
		return ""
	}
	return p.NetworkCertificate.Value
}

// AsksNetworkCertificate tells whether a network of the policy signs in by
// the certificate of the computer.
func (p Policy) AsksNetworkCertificate() bool {
	for _, s := range p.WiFiNetworks {
		if e := s.Value.Enterprise; e != nil && e.Method == MethodTLS {
			return true
		}
	}
	return p.CableAccount != nil && p.CableAccount.Value.Method == MethodTLS
}
