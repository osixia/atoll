package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"
)

// The private authority of the authentication server of an enterprise
// network, Wi-Fi or cable (ARCHITECTURE.md 9.5): public, the root whose
// certificates alone then prove the server, those the system knows no
// longer counting for that network.

// MaxAuthority bounds its certificate, in DER, and maxAuthorityFile the
// file or the text that gives it.
const (
	MaxAuthority     = 4 << 10
	maxAuthorityFile = 16 << 10
)

var (
	errAuthority        = errors.New("Ce fichier n’est pas le certificat de l’autorité d’un serveur. Choisissez-en un autre.")
	errAuthorityRoot    = errors.New("Ce certificat n’est pas celui de l’autorité principale du serveur : demandez à qui gère ce réseau le certificat « racine ».")
	errAuthorityExpired = errors.New("Le certificat de l’autorité du serveur n’est plus valable : demandez le nouveau à qui gère ce réseau.")
	errAuthorityEarly   = errors.New("Le certificat de l’autorité du serveur n’est pas encore valable : vérifiez la date de cet ordinateur.")
)

// CheckAuthority decodes der, the certificate of such an authority: one
// root, bounded, that may sign certificates. A certificate signed by
// another would never prove a server, wpa_supplicant asking for the whole
// chain. Its dates are apart (AuthorityInForce): a document already given
// stays readable once they pass.
func CheckAuthority(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 || len(der) > MaxAuthority {
		return nil, errAuthority
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errAuthority
	}
	if !c.BasicConstraintsValid || !c.IsCA || c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 || !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return nil, errAuthorityRoot
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, errAuthority
		}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return nil, errAuthority
	}
	return c, nil
}

// AuthorityInForce tells why der, checked, does not hold at now, nil when
// it does.
func AuthorityInForce(der []byte, now time.Time) error {
	c, err := CheckAuthority(der)
	switch {
	case err != nil:
		return err
	case now.After(c.NotAfter):
		return errAuthorityExpired
	case now.Before(c.NotBefore):
		return errAuthorityEarly
	}
	return nil
}

// ReadAuthority reads the file data, one certificate in PEM or DER, and
// gives it as EnterpriseAuth.CA holds it: nothing else of the file.
func ReadAuthority(data []byte) (string, error) {
	if len(data) == 0 || len(data) > maxAuthorityFile {
		return "", errAuthority
	}
	der := data
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return "", errAuthority
		}
		der = block.Bytes
	}
	if _, err := CheckAuthority(der); err != nil {
		return "", err
	}
	return AuthorityPEM(der), nil
}

// AuthorityPEM writes der as EnterpriseAuth.CA holds it, empty for none.
func AuthorityPEM(der []byte) string {
	if len(der) == 0 {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Authority is the certificate of the private authority of the server, in
// DER, nil without one: the authorities the system knows. The policy was
// validated.
func (e EnterpriseAuth) Authority() []byte {
	block, _ := pem.Decode([]byte(e.CA))
	if block == nil {
		return nil
	}
	return block.Bytes
}

func (e EnterpriseAuth) validateAuthority() error {
	if e.CA == "" {
		return nil
	}
	if len(e.CA) > maxAuthorityFile || !pemCert.MatchString(e.CA) {
		return errAuthority
	}
	if _, err := ReadAuthority([]byte(e.CA)); err != nil {
		return err
	}
	return nil
}

// CheckNewAuthorities refuses the authorities p gives that former did not
// and that do not hold at now, for a change made on the spot: nobody would
// join these networks.
func (p Policy) CheckNewAuthorities(former Policy, now time.Time) error {
	known := map[string]bool{"": true}
	former.eachAuthority(func(ca string) { known[ca] = true })
	var err error
	p.eachAuthority(func(ca string) {
		if err == nil && !known[ca] {
			err = AuthorityInForce(EnterpriseAuth{CA: ca}.Authority(), now)
		}
	})
	return err
}

func (p Policy) eachAuthority(f func(ca string)) {
	for _, s := range p.WiFiNetworks {
		if e := s.Value.Enterprise; e != nil {
			f(e.CA)
		}
	}
	if p.CableAccount != nil {
		f(p.CableAccount.Value.CA)
	}
}
