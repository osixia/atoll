package policy

import (
	"errors"
	"strings"

	"github.com/osixia/atoll/contracts/systemfetch"
)

// UpdateSource is where the computer downloads the updates of its system,
// on our ISO: a copy of the publication at an address of the organisation
// (ARCHITECTURE.md 13.3, « La source, sur un poste géré »). It says where
// alone: what proves an update is the same whatever the source, the keys and
// the publication metadata of the installed system.
type UpdateSource struct {
	// URL is the HTTPS directory that holds the publication.
	URL string `json:"url"`
	// Authority is the root, in PEM, that alone certifies its server: no
	// public authority is trusted for the updates, and the one of Osixia
	// is limited to its own servers.
	Authority string `json:"authority"`
}

var (
	errUpdateSource          = errors.New("Vérifiez l’adresse des mises à jour. Indiquez une adresse comme https://miroir.example.org/atoll, sans numéro de port.")
	errUpdateSourceAuthority = errors.New("Vérifiez le certificat du serveur des mises à jour. Indiquez le certificat « racine » de votre organisation.")
)

// Validate refuses anything but a canonical address, by name, and one root.
func (s UpdateSource) Validate() error {
	u, err := systemfetch.Base(s.URL)
	if err != nil {
		return errUpdateSource
	}
	// Host has the port too: none is written, 443 going without saying.
	if n := u.Host; !validServerDomain(n) || strings.ToLower(n) != n || !validTimeSuffix(n[strings.LastIndexByte(n, '.')+1:]) {
		return errUpdateSource
	}
	if s.Authority == "" || (EnterpriseAuth{CA: s.Authority}).validateAuthority() != nil {
		return errUpdateSourceAuthority
	}
	// The downloader asks for a root signed by itself; its dates are read
	// at each download.
	c, err := CheckAuthority(s.Certificate())
	if err != nil || c.CheckSignatureFrom(c) != nil {
		return errUpdateSourceAuthority
	}
	return nil
}

// Certificate is the root of the server, in DER.
func (s UpdateSource) Certificate() []byte { return EnterpriseAuth{CA: s.Authority}.Authority() }

// Host is the name of the server, empty without a source.
func (s UpdateSource) Host() string {
	u, err := systemfetch.Base(s.URL)
	if err != nil {
		return ""
	}
	return u.Host
}

// PlannedUpdateSource is the source an installation plan names, checked, the
// root in DER.
func PlannedUpdateSource(url string, authority []byte) (UpdateSource, error) {
	s := UpdateSource{URL: url, Authority: AuthorityPEM(authority)}
	if err := s.Validate(); err != nil {
		return UpdateSource{}, err
	}
	return s, nil
}

// SystemSource is the source the MDM chose, empty for the one of the
// installation plan, else of the installed system: only for the configuration in force, with its Locked
// (ResolveComputer), a value the MDM did not lock counting for nothing.
func (p Computer) SystemSource() UpdateSource {
	if p.UpdateSource == nil || p.Locked[updateSource] != LockAll {
		return UpdateSource{}
	}
	return p.UpdateSource.Value
}
