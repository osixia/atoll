package systemfetch

import (
	"crypto/x509"
	"io"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/systemfetch/v1"
)

const TrustSize = 32 << 10

func SendTrust(w io.Writer, base string, authorities []byte) error {
	return frame.Write(w, &pb.Trust{Base: base, Authorities: authorities}, TrustSize)
}

// Authorities are those of the publication of Osixia, valid ten years at
// most (ARCHITECTURE.md 13.3).
func Authorities(data []byte, now time.Time) (*x509.CertPool, error) {
	return authorities(data, now, true)
}

// ServerAuthorities are those of the server of a source, chosen by the
// agent: the publication's, checked by it as Authorities, or the root of
// the organisation for its own server, whose validity is its own affair.
func ServerAuthorities(data []byte, now time.Time) (*x509.CertPool, error) {
	return authorities(data, now, false)
}

// Concatenated DER, never added to the system pool. Expired certificates
// may coexist with a current one during rotation.
func authorities(data []byte, now time.Time, publication bool) (*x509.CertPool, error) {
	if len(data) == 0 || len(data) > TrustSize-RequestSize {
		return nil, ErrInvalid
	}
	certs, err := x509.ParseCertificates(data)
	if err != nil || len(certs) > 2 {
		return nil, ErrInvalid
	}
	pool := x509.NewCertPool()
	active := false
	for _, c := range certs {
		if !c.IsCA || !c.BasicConstraintsValid || c.CheckSignatureFrom(c) != nil || publication && c.NotAfter.After(c.NotBefore.AddDate(10, 0, 0)) {
			return nil, ErrInvalid
		}
		if !now.Before(c.NotBefore) && now.Before(c.NotAfter) {
			pool.AddCert(c)
			active = true
		}
	}
	if !active {
		return nil, ErrInvalid
	}
	return pool, nil
}
