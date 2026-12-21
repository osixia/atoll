package policy

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/distribution"
)

// The private catalogs the organisation gives a person (ARCHITECTURE.md
// 12.9), in her policy, by their publisher: trusted for her alone, beside
// the catalogs of the whole computer, without asking her anything.
//
// Her access to one, its token, is never in the policy: osixia-atoll-agent
// keeps it in her space, in her vault, set by the administrator, and gives
// it to her session alone, for one catalog at a time, when she reads it.

// MaxCatalogs bounds each list of public or private catalogs.
const MaxCatalogs = 16

// PrivateCatalog is a private catalog the policy gives, its publisher the
// key it is given under: its HTTPS address, its name as the person sees
// it and its public Ed25519 key in hexadecimal.
type PrivateCatalog struct {
	URL  string `json:"url"`
	Name string `json:"name"`
	Key  string `json:"key"`
}

func (p Policy) validateCatalogs() error {
	if len(p.Catalogs) > MaxCatalogs {
		return fmt.Errorf("trop de catalogues privés dans la politique : %d au plus", MaxCatalogs)
	}
	urls := map[string]bool{}
	for _, publisher := range slices.Sorted(maps.Keys(p.Catalogs)) {
		c := p.Catalogs[publisher]
		if err := c.validate(publisher); err != nil {
			return fmt.Errorf("catalogue privé %s : %w", publisher, err)
		}
		if urls[c.URL] {
			return fmt.Errorf("catalogue privé %s : un autre catalogue de la politique a cette adresse", publisher)
		}
		urls[c.URL] = true
	}
	return nil
}

func (c PrivateCatalog) validate(publisher string) error {
	if !publisherPattern.MatchString(publisher) || preinstalledPublisher(publisher) {
		return errors.New("éditeur invalide")
	}
	if validCatalogURL(c.URL) != nil {
		return errors.New("adresse invalide")
	}
	if c.Name == "" || utf8.RuneCountInString(c.Name) > 64 || strings.TrimSpace(c.Name) != c.Name || strings.IndexFunc(c.Name, unicode.IsControl) >= 0 {
		return errors.New("nom invalide")
	}
	if key, err := hex.DecodeString(c.Key); err != nil || len(key) != 32 {
		return errors.New("clé invalide")
	}
	return nil
}

// preinstalledPublisher tells a publisher this build holds, with a key or
// not, that of development included: no policy may supply its key.
func preinstalledPublisher(publisher string) bool {
	if publisher == distribution.Development.Publisher {
		return true
	}
	return slices.ContainsFunc(distribution.Catalogs, func(c distribution.Catalog) bool { return c.Publisher == publisher })
}

// ValidCatalogToken tells whether token can open a private catalog in HTTP
// Basic, as osixia-atoll-fetch sends it: "user:secret" or the secret alone,
// printable ASCII without space, the user without a colon, bounded.
func ValidCatalogToken(token string) bool {
	user, secret, ok := strings.Cut(token, ":")
	if !ok {
		user, secret = "atoll", token
	}
	printable := func(s string, max int) bool {
		if s == "" || len(s) > max {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] <= 0x20 || s[i] >= 0x7f {
				return false
			}
		}
		return true
	}
	return printable(user, 128) && printable(secret, 512)
}

// PublicKey is the key of the catalog, nil when invalid.
func (c PrivateCatalog) PublicKey() []byte {
	key, err := hex.DecodeString(c.Key)
	if err != nil || len(key) != 32 {
		return nil
	}
	return key
}

// GivesCatalog tells whether the policy gives the private catalog at
// address.
func (p Policy) GivesCatalog(address string) bool {
	for _, c := range p.Catalogs {
		if c.URL == address {
			return true
		}
	}
	return false
}
