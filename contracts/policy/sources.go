package policy

import (
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Where islets come from (ARCHITECTURE.md 12.7 and 12.9): a catalog, or a
// file, on a key or on this computer. What decides is the signature: a file
// a trusted key signed is that of its publisher wherever it comes from, so
// that a computer without network takes the islets of its organisation
// from a key. A computer whose organisation gives its catalog trusts it
// alone, never another one, and no file without a trusted publisher.

// CatalogsAddable tells whether another catalog may be trusted: not when
// the organisation gives its own, then the only one.
func (o Organization) CatalogsAddable() bool { return o.Catalog == nil }

// UnverifiedAccepted tells whether an islet file no trusted key signed may
// be added: not when the organisation gives its catalog, nor when the
// policy refuses such files (IsletFilesDisabled).
func (p Policy) UnverifiedAccepted(o Organization) bool {
	return o.CatalogsAddable() && !p.IsletFilesDisabled
}

// OrganizationCatalog is the catalog of the organisation, the one a
// computer it manages trusts: its HTTPS address, its publisher, as in the
// files of its islets, and its public Ed25519 key, in hexadecimal.
type OrganizationCatalog struct {
	URL       string `json:"url"`
	Publisher string `json:"publisher"`
	Key       string `json:"key"`
}

var publisherPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Validate bounds the catalog as osixia-atoll-agent bounds those it trusts: HTTPS
// on port 443, a publisher, a key of Ed25519.
func (c OrganizationCatalog) Validate() error {
	switch {
	case validCatalogURL(c.URL) != nil:
		return errors.New("catalogue de l’organisation : adresse invalide")
	case !publisherPattern.MatchString(c.Publisher) || c.Publisher == "osixia":
		return errors.New("catalogue de l’organisation : éditeur invalide")
	}
	if key, err := hex.DecodeString(c.Key); err != nil || len(key) != 32 {
		return errors.New("catalogue de l’organisation : clé invalide")
	}
	return nil
}

// validCatalogURL bounds the address of a catalog: HTTPS on port 443,
// without user, query nor fragment.
func validCatalogURL(address string) error {
	u, err := url.Parse(address)
	switch {
	case err != nil, len(address) > 2048, u.Scheme != "https", u.Host == "", u.User != nil, u.Fragment != "", u.RawQuery != "",
		u.Port() != "" && u.Port() != "443", strings.ContainsAny(address, " \\"):
		return errors.New("adresse invalide")
	}
	return nil
}

// PublicKey is the key of the catalog, nil when invalid.
func (c OrganizationCatalog) PublicKey() []byte {
	key, err := hex.DecodeString(c.Key)
	if err != nil || len(key) != 32 {
		return nil
	}
	return key
}
