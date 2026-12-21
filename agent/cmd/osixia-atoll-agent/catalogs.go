package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"maps"
	"slices"
	"sync"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/transferstate"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// withCatalogs adds the catalogs trusted, those preinstalled included, to
// the local API, call (ARCHITECTURE.md 12.9): adding and removing one,
// reserved functions that withAdmin guards, permitted only where islets may
// be added, adding one only where the organisation, organization, gives no
// catalog of its own; the list in every response, for the interface to read
// them by their key, without those whose key the organisation revokes.
//
// The private catalogs the policy of the person served gives her, served,
// count for her alone, neither added nor removed by her; their tokens are
// kept in her space: ACTION_SET_CATALOG_TOKEN, reserved, keeps one,
// ACTION_CATALOG_TOKEN gives it to her session, while her space is open.
func withCatalogs(call func(context.Context, *agentv1.Request) *agentv1.Response, own *ownCatalogs, allowed func() bool, organization func() policy.Organization, served servedCatalogs) func(context.Context, *agentv1.Request) *agentv1.Response {
	snapshot := func(ctx context.Context, err error) *agentv1.Response {
		response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var response *agentv1.Response
		switch r.Action {
		case agentv1.Action_ACTION_ADD_CATALOG, agentv1.Action_ACTION_REMOVE_CATALOG:
			var err error
			switch {
			case !allowed():
				err = errors.New("Ajouter un catalogue n’est pas permis sur cet ordinateur.")
			case r.Catalog == nil:
				err = catalogtrust.ErrInvalid
			case r.Action == agentv1.Action_ACTION_ADD_CATALOG && !organization().CatalogsAddable():
				err = errors.New("Cet ordinateur n’utilise que les catalogues de son organisation.")
			case slices.ContainsFunc(served.given(), func(c catalogtrust.Catalog) bool {
				return c.URL == r.Catalog.Url || r.Action == agentv1.Action_ACTION_ADD_CATALOG && c.Publisher == r.Catalog.Publisher
			}):
				// One publisher, one catalog: that of the policy.
				err = lockedRefusal(errGivenCatalog, policy.SetBy(served.policy(served.person()).Locked, "catalogs"), "Ce catalogue est donné")
			case r.Action == agentv1.Action_ACTION_ADD_CATALOG:
				c := catalogtrust.Catalog{URL: r.Catalog.Url, Publisher: r.Catalog.Publisher, Name: r.Catalog.Name, Key: r.Catalog.Key, ServerPin: r.Catalog.ServerPin}
				if c.Validate() != nil || c.ServerPin == "" || len(r.IsletCatalogs) != 1 || r.IsletCatalogs[0] == nil {
					err = catalogtrust.ErrInvalid
					break
				}
				proof := r.IsletCatalogs[0]
				signed, verifyErr := catalog.ParseCandidate(proof.Catalog, proof.Signature, c.Key)
				if verifyErr != nil || signed.Publisher != c.Publisher || signed.Name != c.Name {
					err = catalogtrust.ErrInvalid
					break
				}
				if isletfile.Revoked(c.Key, organization().RevokedKeys) {
					err = catalogtrust.ErrRevoked
					break
				}
				if err = own.change(func(l *catalogtrust.List) error { return l.Add(c) }); err == nil {
					log.Printf("catalogs: %s (%s) trusted", c.Publisher, c.URL)
				}
			default:
				if err = own.change(func(l *catalogtrust.List) error { return l.Remove(r.Catalog.Url) }); err == nil {
					log.Printf("catalogs: %s no longer trusted", r.Catalog.Url)
				}
			}
			response = snapshot(ctx, err)
		case agentv1.Action_ACTION_SET_CATALOG_TOKEN:
			response = snapshot(ctx, served.setToken(r.Catalog, r.CatalogToken))
		case agentv1.Action_ACTION_CATALOG_TOKEN:
			// The token alone, with the catalogs below.
			response = &agentv1.Response{}
			var err error
			if response.CatalogToken, err = served.token(r.Catalog, own.File(), organization()); err != nil {
				response.Error = err.Error()
			}
		default:
			response = call(ctx, r)
		}
		o := organization()
		for _, c := range trustedNow(own.File(), o, served.given()) {
			if isletfile.Revoked(ed25519.PublicKey(c.Key), o.RevokedKeys) {
				continue
			}
			response.Catalogs = append(response.Catalogs, &agentv1.TrustedCatalog{Url: c.URL, Publisher: c.Publisher, Name: c.Name, Key: c.Key, ServerPin: c.ServerPin, Builtin: c.Builtin, Given: c.Given})
		}
		return response
	}
}

var (
	errGivenCatalog     = errors.New("Ce catalogue est donné par l’administrateur.")
	errCatalogNoToken   = errors.New("Ce catalogue ne peut pas être lu pour le moment.")
	errTokenSpaceClosed = errors.New("L’accès à ce catalogue s’enregistre pendant la session de cette personne, son espace ouvert.")
	errTokenNotGiven    = errors.New("Ce catalogue n’est plus dans les réglages de cette personne.")
	errTokenInvalid     = errors.New("Ce jeton d’accès n’est pas valide : une ligne, sans espace.")
)

// servedCatalogs are the private catalogs the policy of the person served
// gives her (ARCHITECTURE.md 12.9): person, the one served, empty before;
// policy, the policy of a person; open, whether her space is open; tokens,
// their tokens, kept in her space.
type servedCatalogs struct {
	person func() string
	policy func(string) policy.Policy
	open   func() bool
	tokens *givenTokens
	store  *policystore.Store
}

// setToken keeps token as the token of the private catalog c the policy of
// the person served gives her, in her space, open; empty, takes it away,
// for a catalog given or no longer.
func (s servedCatalogs) setToken(c *agentv1.TrustedCatalog, token string) error {
	if c == nil {
		return catalogtrust.ErrInvalid
	}
	if s.person == nil || s.policy == nil || s.open == nil || s.tokens == nil || s.store == nil {
		return errTokenSpaceClosed
	}
	person := s.person()
	if person == "" || !s.open() {
		return errTokenSpaceClosed
	}
	if token != "" && !policy.ValidCatalogToken(token) {
		return errTokenInvalid
	}
	if err := s.store.WithCatalogTokens(person, policy.Administer, func(p policy.Policy) error {
		if token != "" && !p.GivesCatalog(c.Url) {
			return errTokenNotGiven
		}
		return s.tokens.set(c.Url, token, p.GivesCatalog)
	}); err != nil {
		return err
	}
	if token == "" {
		log.Printf("catalogs: token of %s taken away", c.Url)
	} else {
		log.Printf("catalogs: token of %s kept", c.Url)
	}
	return nil
}

// given are the private catalogs of the person served; none before one
// is.
func (s servedCatalogs) given() []catalogtrust.Catalog {
	if s.person == nil || s.policy == nil {
		return nil
	}
	person := s.person()
	if person == "" {
		return nil
	}
	return givenCatalogs(s.policy(person))
}

// token gives the token of the private catalog c for the person served,
// to her session alone, while her space is open: only for a catalog her
// policy gives and that she trusts now (trustedNow, under own and o), not
// revoked, so that it goes to its server alone.
func (s servedCatalogs) token(c *agentv1.TrustedCatalog, own catalogtrust.File, o policy.Organization) (string, error) {
	if c == nil || s.person == nil || s.policy == nil || s.open == nil || s.tokens == nil {
		return "", errCatalogNoToken
	}
	person := s.person()
	if person == "" || !s.open() {
		return "", errCatalogNoToken
	}
	p := s.policy(person)
	trusted := slices.ContainsFunc(trustedNow(own, o, givenCatalogs(p)), func(t catalogtrust.Catalog) bool {
		return t.Given && t.URL == c.Url && !isletfile.Revoked(ed25519.PublicKey(t.Key), o.RevokedKeys)
	})
	token := ""
	if p.GivesCatalog(c.Url) {
		token = s.tokens.token(c.Url)
	}
	if !trusted || token == "" {
		return "", errCatalogNoToken
	}
	return token, nil
}

// givenCatalogs are the private catalogs the policy p gives, by their
// publisher.
func givenCatalogs(p policy.Policy) []catalogtrust.Catalog {
	var out []catalogtrust.Catalog
	for _, publisher := range slices.Sorted(maps.Keys(p.Catalogs)) {
		c := p.Catalogs[publisher]
		out = append(out, catalogtrust.Catalog{URL: c.URL, Publisher: publisher, Name: c.Name, Key: c.PublicKey(), Given: true})
	}
	return out
}

// ownCatalogsFile is the file of the catalogs of the person in the folder
// of osixia-atoll-agent in their space, sealed.
const ownCatalogsFile = "catalogs.json"

// ownCatalogs are the catalogs the person open added and the publishers of
// the preinstalled ones they removed (ARCHITECTURE.md 2.1, 12.9): in their
// space, sealed by osixia-atoll-agent, adding or removing one being
// reserved. While no space is open, none: the preinstalled catalogs alone,
// an islet of a catalog of the person verified by it only once their vault
// is open.
type ownCatalogs struct {
	// edit holds a change from its reading to its writing.
	edit  sync.Mutex
	mu    sync.Mutex
	files personaldir.Files
	now   catalogtrust.File
}

func newOwnCatalogs() *ownCatalogs { return &ownCatalogs{files: personaldir.Closed{}} }

// readOwnCatalogs reads the catalogs kept in files: missing, removed from
// the space, changed or not valid, none, the last two logged.
func readOwnCatalogs(files personaldir.Files) catalogtrust.File {
	raw, err := files.Read(ownCatalogsFile, catalogtrust.MaxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return catalogtrust.File{}
	}
	if err != nil {
		log.Printf("catalogs: those of the person left out: %v", err)
		return catalogtrust.File{}
	}
	f, err := catalogtrust.Decode(raw)
	if err != nil {
		log.Printf("catalogs: those of the person left out: %v", err)
		return catalogtrust.File{}
	}
	return f
}

// Reload takes the catalogs of the space now open, sealed; none when it
// closes (personaldir.Closed).
func (o *ownCatalogs) Reload(files personaldir.Files) {
	o.edit.Lock()
	defer o.edit.Unlock()
	f := readOwnCatalogs(files)
	o.mu.Lock()
	o.files, o.now = files, f
	o.mu.Unlock()
}

// File gives the catalogs of the person open, none while no space is.
func (o *ownCatalogs) File() catalogtrust.File {
	if o == nil {
		return catalogtrust.File{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.now
}

// change applies a change to the list of the person, kept in their space
// before it counts.
func (o *ownCatalogs) change(apply func(*catalogtrust.List) error) error {
	o.edit.Lock()
	defer o.edit.Unlock()
	o.mu.Lock()
	files, now := o.files, o.now
	o.mu.Unlock()
	l, left := catalogtrust.New(now, func(next catalogtrust.File) error {
		raw, err := next.Encode()
		if err != nil {
			return err
		}
		if err := files.Write(ownCatalogsFile, raw); errors.Is(err, personaldir.ErrClosed) || errors.Is(err, personaldir.ErrPaused) {
			return err
		} else if err != nil {
			log.Printf("catalogs: not kept: %v", err)
			return errors.New("Ce changement de catalogue n’a pas pu être enregistré.")
		}
		o.mu.Lock()
		o.now = next
		o.mu.Unlock()
		return nil
	})
	for _, err := range left {
		log.Printf("catalogs: left out of those of the person: %v", err)
	}
	return apply(l)
}

// A nonempty organization list replaces the defaults and personal catalogs,
// even when no selected key is usable. Private grants still apply.
func trustedNow(own catalogtrust.File, o policy.Organization, given []catalogtrust.Catalog) []catalogtrust.Catalog {
	if len(o.PublicCatalogs) > 0 {
		var fixed []catalogtrust.Catalog
		for _, c := range o.PublicCatalogs {
			name, url, builtin := o.Name, c.URL, false
			if installed, ok := c.Preinstalled(); ok {
				name, url, builtin = installed.Name, installed.URL, true
			} else if len(o.PublicCatalogs) > 1 {
				name = c.Publisher
			}
			key := c.PublicKey()
			if len(key) != ed25519.PublicKeySize {
				continue
			}
			fixed = append(fixed, catalogtrust.Catalog{URL: url, Publisher: c.Publisher, Name: name, Key: key, Builtin: builtin})
		}
		return catalogtrust.WithGiven(fixed, given, nil)
	}
	l, _ := catalogtrust.New(own, nil)
	var builtin, added []catalogtrust.Catalog
	for _, c := range l.List() {
		if c.Builtin {
			builtin = append(builtin, c)
		} else {
			added = append(added, c)
		}
	}
	return catalogtrust.WithGiven(builtin, given, added)
}

// A preinstalled catalog or any public organization catalog can authorize a
// common reference. A publisher trusted only for files has no catalog.
func commonCatalogKeys(o policy.Organization) []isletfile.Key {
	var keys []isletfile.Key
	for _, c := range trustedNow(catalogtrust.File{}, o, nil) {
		if c.URL != "" {
			keys = append(keys, isletfile.Key{Publisher: c.Publisher, Public: c.Key})
		}
	}
	return isletfile.Trusted(keys, o.RevokedKeys)
}

// trustedKeys are the keys of the catalogs trusted under own, o and given,
// those revoked by this build or by the organisation left out: what
// verifies the manifest of an islet added (islets.add), as the interface
// verifies its file.
func trustedKeys(own catalogtrust.File, o policy.Organization, given []catalogtrust.Catalog) []isletfile.Key {
	var keys []isletfile.Key
	for _, c := range trustedNow(own, o, given) {
		keys = append(keys, isletfile.Key{Publisher: c.Publisher, Public: ed25519.PublicKey(slices.Clone(c.Key))})
	}
	return isletfile.Trusted(keys, o.RevokedKeys)
}

// givenTokens are the tokens of the private catalogs the policy of the
// person open gives her (ARCHITECTURE.md 12.9), by their address, kept by
// osixia-atoll-agent in its folder in her space, in her vault: none while
// no space is open. Set by the administrator (servedCatalogs.setToken),
// read for her session alone.
type givenTokens struct {
	// edit holds a change from its reading to its writing.
	edit  sync.Mutex
	mu    sync.Mutex
	files personaldir.Files
	now   map[string]string
}

func newGivenTokens() *givenTokens { return &givenTokens{files: personaldir.Closed{}} }

// readGivenTokens reads the tokens kept in files: missing, none; not
// valid, none, logged.
func readGivenTokens(files personaldir.Files) map[string]string {
	raw, err := files.Read(transferstate.GivenCatalogTokens, transferstate.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		var tokens map[string]string
		if tokens, err = transferstate.GivenTokens(raw); err == nil {
			return tokens
		}
	}
	log.Printf("catalogs: tokens of the private catalogs left out: %v", err)
	return nil
}

// Reload takes the tokens of the space now open; none when it closes
// (personaldir.Closed).
func (g *givenTokens) Reload(files personaldir.Files) {
	g.edit.Lock()
	defer g.edit.Unlock()
	tokens := readGivenTokens(files)
	g.mu.Lock()
	g.files, g.now = files, tokens
	g.mu.Unlock()
}

// token is the token kept for the catalog at address, empty without.
func (g *givenTokens) token(address string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now[address]
}

// set keeps token for the catalog at address, takes it away when empty,
// and those of the catalogs no longer given with it, written in the space
// before it counts.
func (g *givenTokens) set(address, token string, given func(string) bool) error {
	g.edit.Lock()
	defer g.edit.Unlock()
	g.mu.Lock()
	files, next := g.files, maps.Clone(g.now)
	g.mu.Unlock()
	if next == nil {
		next = map[string]string{}
	}
	next[address] = token
	maps.DeleteFunc(next, func(a, t string) bool { return t == "" || !given(a) })
	raw, err := json.Marshal(next)
	if err == nil {
		_, err = transferstate.GivenTokens(raw)
	}
	if err == nil {
		err = files.Write(transferstate.GivenCatalogTokens, raw)
	}
	if errors.Is(err, personaldir.ErrClosed) {
		return errTokenSpaceClosed
	}
	if err != nil {
		log.Printf("catalogs: token not kept: %v", err)
		return errors.New("Cet accès au catalogue n’a pas pu être enregistré.")
	}
	g.mu.Lock()
	g.now = next
	g.mu.Unlock()
	return nil
}
