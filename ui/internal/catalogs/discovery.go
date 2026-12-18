package catalogs

import (
	"context"
	"crypto/ed25519"
	"errors"
	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/ui/internal/fetch"
)

// Discovery is provisional. Neither key is trusted until the person
// confirms and the agent accepts the catalog.
type Discovery struct {
	Address, Pin   string
	Raw, Signature []byte
	Key            ed25519.PublicKey
	Catalog        catalog.Catalog
	Private        bool
}

var ErrPublicKey = errors.New("La clé de l’éditeur est absente ou illisible. Demandez-lui de publier catalog.pub avec le catalogue.")

func (c *Catalogs) Discover(ctx context.Context, address, pin, token string) (Discovery, error) {
	return c.discover(ctx, address, pin, token, nil)
}

func (c *Catalogs) DiscoverPublication(ctx context.Context, address, pin string, authorities func(context.Context) ([]byte, error)) (Discovery, error) {
	if authorities == nil {
		return Discovery{}, ErrIdentity
	}
	return c.discover(ctx, address, pin, "", authorities)
}

func (c *Catalogs) discover(ctx context.Context, address, pin, token string, authorities func(context.Context) ([]byte, error)) (Discovery, error) {
	var empty Discovery
	address, err := CatalogURL(address)
	if err != nil {
		return empty, err
	}
	if err := CheckToken(token); err != nil {
		return empty, err
	}
	d := Discovery{Address: address, Pin: pin}
	src := Source{URL: address, Token: token, ServerPin: pin, Publication: authorities}
	if err := src.preparePublication(ctx); err != nil {
		return empty, err
	}
	var first *string
	if pin == "" {
		if token != "" {
			return empty, ErrIdentity
		}
		first = &d.Pin
	} else if !fetch.ValidPin(pin) {
		return empty, ErrIdentity
	}
	failure := func(err error) (Discovery, error) {
		if errors.Is(err, fetch.ErrReason(fetch.ReasonIdentity)) {
			return empty, ErrIdentity
		}
		if authorities == nil && errors.Is(err, fetch.ErrReason(fetch.ReasonPrivate)) && fetch.ValidPin(d.Pin) {
			if token != "" {
				return empty, errors.New("Le serveur a refusé ce jeton d’accès.")
			}
			d.Private = true
			return d, nil
		}
		return empty, ErrUnreachable
	}
	raw, err := c.index(ctx, src, fetch.Index{URL: address, Max: catalog.MaxSize}, first)
	if err != nil {
		return failure(err)
	}
	if !fetch.ValidPin(d.Pin) {
		return empty, ErrIdentity
	}
	src.ServerPin = d.Pin
	side := func(name string) ([]byte, error) {
		u, err := resolve(address, name)
		if err != nil {
			return nil, ErrAddress
		}
		return c.index(ctx, src, fetch.Index{URL: u, Max: 128}, nil)
	}
	key, err := side(catalog.PublicFile)
	if err != nil {
		if errors.Is(err, fetch.ErrReason(fetch.ReasonNetwork)) {
			return empty, ErrPublicKey
		}
		return failure(err)
	}
	if d.Key, err = ParseKey(string(key)); err != nil {
		return empty, ErrPublicKey
	}
	sig, err := side(catalog.SignatureFile)
	if err != nil {
		return failure(err)
	}
	if d.Catalog, err = catalog.ParseCandidate(raw, sig, d.Key); err != nil {
		return empty, ErrRefused
	}
	d.Raw, d.Signature = raw, sig
	return d, nil
}
