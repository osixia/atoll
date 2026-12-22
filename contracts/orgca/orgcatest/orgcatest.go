// Package orgcatest makes, for tests, the CA of an organization and its
// signing key (contracts/orgca), valid from 2000 to 2100, whatever the
// clock of a test: one that checks the dates makes its own.
package orgcatest

import (
	"time"

	"github.com/osixia/atoll/contracts/orgca"
)

// Org is the CA of an organization for a test, and a key it certifies.
type Org struct {
	Authority orgca.Authority
	Signer    orgca.Signer
}

// Authorities are the CAs an organization file names: its own.
func (o *Org) Authorities() [][]byte { return [][]byte{o.Authority.Certificate} }

// NewSigner is another signing key certified by the same CA, as when a key
// is replaced.
func (o *Org) NewSigner() orgca.Signer {
	s, err := o.Authority.NewSigner("MDM d’essai", from, until)
	if err != nil {
		panic(err)
	}
	return s
}

var (
	from  = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	until = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

// New makes a CA and a key it certifies. It panics on a failure, for a
// variable of a test.
func New() *Org {
	a, err := orgca.NewAuthority("Organisation d’essai", from, until)
	if err != nil {
		panic(err)
	}
	o := &Org{Authority: a}
	o.Signer = o.NewSigner()
	return o
}
