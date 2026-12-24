package desktop

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"log"
	"maps"
	"slices"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The private catalogs the policy gives the person open (contracts/policy
// catalogs.go, ARCHITECTURE.md 12.9), set by the administrator in
// Administration, each with her access: osixia-atoll-agent keeps the token
// in her space, apart from the policy, and gives it to her session alone;
// the interface never reads it back, only sends a new one.

// PolicyCatalogView is a private catalog of the policy, for the page,
// without its token.
type PolicyCatalogView struct {
	Publisher string `json:"publisher"`
	Name      string `json:"name"`
	URL       string `json:"url"`
}

func (a *App) policyCatalogs() []PolicyCatalogView {
	p := a.policy()
	out := []PolicyCatalogView{}
	for _, publisher := range slices.Sorted(maps.Keys(p.Catalogs)) {
		c := p.Catalogs[publisher]
		out = append(out, PolicyCatalogView{Publisher: publisher, Name: settings.DisplayName(c.Name, publisher), URL: c.URL})
	}
	return out
}

var (
	errPolicyCatalogToken = errors.New("Donnez le jeton d’accès de cette personne à ce catalogue.")
	errPolicyCatalogTaken = errors.New("Ce catalogue est déjà sur cet ordinateur pour tout le monde.")
	errPolicyCatalogGone  = errors.New("Ce catalogue n’est plus dans les réglages de cette personne.")
)

// Check the organization document too: the list of trusted catalogs can
// change separately, and excludes revoked keys and unpublished keys.
func organizationCatalogAt(org policy.Organization, address string) bool {
	for _, public := range org.PublicCatalogs {
		url := public.URL
		if built, ok := public.Preinstalled(); ok {
			url = built.URL
		}
		if policy.SameCatalogAddress(url, address) {
			return true
		}
	}
	return false
}

// readPolicyCatalog reads the catalog at address with key and token, as
// the administrator gave them: it opens with them, or the reason why not.
func (a *App) readPolicyCatalog(address string, key ed25519.PublicKey, token string) (catalog.Catalog, error) {
	if a.Catalogs == nil || a.Agent == nil {
		return catalog.Catalog{}, errors.New("Les catalogues ne sont pas disponibles ici.")
	}
	if token == "" {
		return catalog.Catalog{}, errPolicyCatalogToken
	}
	// Check the address before the first authenticated request, including
	// when renewing a token after the list of public catalogs changed.
	org := a.organizationNow()
	if organizationCatalogAt(org, address) {
		return catalog.Catalog{}, errPolicyCatalogTaken
	}
	for _, t := range a.trustedCatalogs() {
		if !t.Given && (t.Builtin || !org.CatalogsAddable()) && policy.SameCatalogAddress(t.URL, address) {
			return catalog.Catalog{}, errPolicyCatalogTaken
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), readCatalogWithin)
	defer cancel()
	return a.Catalogs.ReadCandidate(ctx, address, key, token)
}

// AddPolicyCatalog gives the person open the private catalog at address,
// signed by key, with her token, in her policy, in the administrator mode:
// read first with them, so that what is given opens. One of a publisher
// already given is replaced.
func (p *API) AddPolicyCatalog(address, key, token string) error {
	if p.app.policy().Locked["catalogs"] == policy.LockAll {
		return policy.ErrLockedByOrganization
	}
	address, err := catalogs.CatalogURL(address)
	if err != nil {
		return err
	}
	public, err := catalogs.ParseKey(key)
	if err != nil {
		return err
	}
	c, err := p.app.readPolicyCatalog(address, public, token)
	if err != nil {
		return err
	}
	// A catalog of the whole computer is not given again to one person.
	for _, t := range p.app.trustedCatalogs() {
		if !t.Given && (t.Builtin || !p.app.organizationNow().CatalogsAddable()) && (t.Publisher == c.Publisher || policy.SameCatalogAddress(t.URL, address)) {
			return errPolicyCatalogTaken
		}
	}
	// Given first, then its token, which osixia-atoll-agent keeps only for
	// a catalog the policy gives.
	if err := p.app.editPolicy(func(q *policy.Policy) error {
		if q.Catalogs == nil {
			q.Catalogs = map[string]policy.PrivateCatalog{}
		}
		for publisher, given := range q.Catalogs {
			if policy.SameCatalogAddress(given.URL, address) && publisher != c.Publisher {
				delete(q.Catalogs, publisher)
			}
		}
		q.Catalogs[c.Publisher] = policy.PrivateCatalog{URL: address, Name: settings.DisplayName(c.Name, c.Publisher), Key: hex.EncodeToString(public)}
		return nil
	}); err != nil {
		return err
	}
	return p.app.setPolicyCatalogToken(address, token)
}

// setPolicyCatalogToken gives osixia-atoll-agent the token of the person
// open to the catalog at address, empty to take it away.
func (a *App) setPolicyCatalogToken(address, token string) error {
	return a.editPolicyBy(func(ctx context.Context) error { return a.Agent.SetCatalogToken(ctx, address, token) })
}

// SetPolicyCatalogToken replaces the token of the person open to the
// private catalog of publisher, read first with it.
func (p *API) SetPolicyCatalogToken(publisher, token string) error {
	current := p.app.policy()
	if current.Locked[policy.CatalogTokensLock] == policy.LockAll {
		return policy.ErrLockedByOrganization
	}
	given, ok := current.Catalogs[publisher]
	if !ok {
		return errPolicyCatalogGone
	}
	c, err := p.app.readPolicyCatalog(given.URL, given.PublicKey(), token)
	if err != nil {
		return err
	}
	if c.Publisher != publisher {
		return catalogs.ErrRefused
	}
	return p.app.setPolicyCatalogToken(given.URL, token)
}

// RemovePolicyCatalog takes the private catalog of publisher out of the
// policy of the person open, then its token out of her space: one left
// there no longer counts, the catalog no longer given, and goes at the
// next token kept. The islets added from it stay, no longer verified at
// their next import.
func (p *API) RemovePolicyCatalog(publisher string) error {
	var address string
	if err := p.app.editPolicy(func(q *policy.Policy) error {
		c, ok := q.Catalogs[publisher]
		if !ok {
			return errPolicyCatalogGone
		}
		address = c.URL
		delete(q.Catalogs, publisher)
		if len(q.Catalogs) == 0 {
			q.Catalogs = nil
		}
		return nil
	}); err != nil {
		return err
	}
	if err := p.app.setPolicyCatalogToken(address, ""); err != nil {
		log.Printf("catalogs: token of %s left in the space: %v", address, err)
	}
	return nil
}
