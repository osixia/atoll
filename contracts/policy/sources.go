package policy

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/osixia/atoll/contracts/distribution"
)

// Where islets come from (ARCHITECTURE.md 12.7 and 12.9): a catalog, or a
// file, on a key or on this computer. What decides is the signature: a file
// a trusted key signed is that of its publisher wherever it comes from, so
// that a computer without network takes the islets of its organisation
// from a key. A computer whose organisation gives public catalogs trusts
// only those public catalogs, and no file without a trusted publisher.

// CatalogsAddable tells whether another catalog may be trusted: not when
// the organisation supplies its own list.
func (o Organization) CatalogsAddable() bool { return len(o.PublicCatalogs) == 0 }

// UnverifiedAccepted tells whether an islet file no trusted key signed may
// be added: not when the organisation gives public catalogs, nor when the
// policy refuses such files (IsletFilesDisabled).
func (p Policy) UnverifiedAccepted(o Organization) bool {
	return o.CatalogsAddable() && !p.IsletFilesDisabled
}

// OrganizationCatalog selects a preinstalled catalog by publisher alone,
// or supplies a publisher, HTTPS address and Ed25519 public key in hex.
type OrganizationCatalog struct {
	URL       string `json:"url,omitempty"`
	Publisher string `json:"publisher"`
	Key       string `json:"key,omitempty"`
}

var publisherPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Preinstalled resolves an explicit selection. A distribution can declare
// a catalog before providing its key: selectable, but not yet trusted.
func (c OrganizationCatalog) Preinstalled() (distribution.Catalog, bool) {
	if c.URL == "" && c.Key == "" {
		for _, d := range distribution.Catalogs {
			if d.Publisher == c.Publisher && d.URL != "" {
				return d, true
			}
		}
	}
	return distribution.Catalog{}, false
}

// SameCatalogAddress compares valid HTTPS catalog addresses. An explicit
// default port, the case of the host and an empty root path do not change
// the destination. Keep the escaped path exact, including its case.
func SameCatalogAddress(a, b string) bool {
	return validCatalogURL(a) == nil && validCatalogURL(b) == nil && catalogAddress(a) == catalogAddress(b)
}

func catalogAddress(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return strings.ToLower(u.Hostname()) + path
}

func (o Organization) validatePublicCatalogs() error {
	if len(o.PublicCatalogs) > MaxCatalogs {
		return fmt.Errorf("trop de catalogues publics : %d au plus", MaxCatalogs)
	}
	publishers, addresses := map[string]bool{}, map[string]bool{}
	for _, c := range o.PublicCatalogs {
		if err := c.Validate(); err != nil {
			return err
		}
		address := c.URL
		if d, ok := c.Preinstalled(); ok {
			address = d.URL
		}
		address = catalogAddress(address)
		if publishers[c.Publisher] || addresses[address] {
			return errors.New("catalogues publics : éditeur ou adresse en double")
		}
		publishers[c.Publisher], addresses[address] = true, true
	}
	return nil
}

// Validate never allows an organisation to replace a preinstalled source.
func (c OrganizationCatalog) Validate() error {
	if !publisherPattern.MatchString(c.Publisher) {
		return errors.New("catalogue de l’organisation : éditeur invalide")
	}
	if _, ok := c.Preinstalled(); ok {
		return nil
	}
	if preinstalledPublisher(c.Publisher) {
		return errors.New("catalogue de l’organisation : éditeur réservé")
	}
	if validCatalogURL(c.URL) != nil {
		return errors.New("catalogue de l’organisation : adresse invalide")
	}
	address := catalogAddress(c.URL)
	for _, d := range distribution.Catalogs {
		if d.URL != "" && catalogAddress(d.URL) == address {
			return errors.New("catalogue de l’organisation : adresse réservée")
		}
	}
	if len(c.PublicKey()) != 32 {
		return errors.New("catalogue de l’organisation : clé invalide")
	}
	return nil
}

// validCatalogURL bounds the address of a catalog: HTTPS on port 443,
// without user, query nor fragment.
func validCatalogURL(address string) error {
	u, err := url.Parse(address)
	switch {
	case err != nil, len(address) > 2048, u.Scheme != "https", u.Hostname() == "", u.User != nil, u.Fragment != "", u.RawQuery != "", u.ForceQuery, strings.Contains(address, "#"),
		u.Port() != "" && u.Port() != "443", strings.ContainsAny(address, " \\"):
		return errors.New("adresse invalide")
	}
	return nil
}

// PublicKey is the key of the catalog, nil when invalid.
func (c OrganizationCatalog) PublicKey() []byte {
	value := c.Key
	if d, ok := c.Preinstalled(); ok {
		value = d.Key
	} else if preinstalledPublisher(c.Publisher) {
		return nil
	}
	key, err := hex.DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil
	}
	return key
}
