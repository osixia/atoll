package policy

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// The archipelagos (ARCHITECTURE.md 10.2, 12.11), as many as one wants,
// each by its identifier: those of the person by a number, 1 the one every
// islet is in until put elsewhere; those of the policy by their key, which
// starts with a letter, travail, the same on every computer. The policy may
// give one its name and its cohabitation, each imposed or proposed, and fix
// its members; it places an instance in one, imposed or proposed
// (Islet.Archipelago). osixia-atoll-agent refuses the sends with the archipelago
// that applies, the interface puts in standby or closes with it.

// DefaultArchipelago is that of an islet put nowhere else.
const DefaultArchipelago = "1"

// MaxArchipelagos bounds the archipelagos a document names, for its strict
// reading only.
const MaxArchipelagos = 256

var (
	personArchipelago = regexp.MustCompile(`^[1-9][0-9]{0,5}$`)
	policyArchipelago = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// ValidArchipelago tells an identifier of an archipelago, of the person or
// of the policy.
func ValidArchipelago(id string) bool {
	return personArchipelago.MatchString(id) || policyArchipelago.MatchString(id)
}

// PersonArchipelago tells an identifier of an archipelago of the person.
func PersonArchipelago(id string) bool { return personArchipelago.MatchString(id) }

// Cohabitation is what happens to the islets open in an archipelago when
// one of another opens: they stop, go to standby, or, none, stay open
// beside those of the others that stay open too.
type Cohabitation string

const (
	CohabitationStop    Cohabitation = "stop"
	CohabitationStandby Cohabitation = "standby"
	CohabitationNone    Cohabitation = "none"
)

// Archipelago is an archipelago of the policy, fixed whole (decided on 18
// November 2026): its name, its cohabitation, its islets in their order on
// the home page, which the person may neither change nor move one in or out
// of. Of the computer only. Its islets are imposed on the computer too
// (Islet.Installed), which fetches those it lacks.
type Archipelago struct {
	Name         string       `json:"name"`
	Cohabitation Cohabitation `json:"cohabitation"`
	Islets       []IsletRef   `json:"islets"`
}

// IsletRef names an islet of an archipelago as Named does: its instance
// name and its signed image, publisher/islet, or an environment of base by
// its identifier, without image.
type IsletRef struct {
	Key   string `json:"key"`
	Image string `json:"image,omitempty"`
}

// valid bounds a ref: a name, an image publisher/islet or none.
func (r IsletRef) valid() bool {
	return r.Key != "" && len(r.Key) <= 64 && len(r.Image) <= 129 && (r.Image == "" || strings.Count(r.Image, "/") == 1)
}

// Named is the islet ref names.
func (r IsletRef) Named() Named { return Named{Key: r.Key, Image: r.Image} }

// maxArchipelagoIslets bounds the islets of an archipelago.
const maxArchipelagoIslets = 64

func (p Policy) validateArchipelagos() error {
	if len(p.Archipelagos) > MaxArchipelagos {
		return fmt.Errorf("trop d’archipels dans la politique")
	}
	seen := map[IsletRef]bool{}
	for key, a := range p.Archipelagos {
		if !policyArchipelago.MatchString(key) {
			return fmt.Errorf("archipel %q inconnu : un nom en minuscules, chiffres et tirets, commençant par une lettre", key)
		}
		if !validName(a.Name) {
			return fmt.Errorf("nom de l’archipel %s invalide", key)
		}
		if c := a.Cohabitation; c != CohabitationStop && c != CohabitationStandby && c != CohabitationNone {
			return fmt.Errorf("cohabitation de l’archipel %s invalide", key)
		}
		if len(a.Islets) > maxArchipelagoIslets {
			return fmt.Errorf("trop d’îlots dans l’archipel %s", key)
		}
		for _, r := range a.Islets {
			if !r.valid() {
				return fmt.Errorf("îlot de l’archipel %s invalide", key)
			}
			// One archipelago for an islet, once.
			if seen[r] {
				return fmt.Errorf("îlot %s dans deux archipels, ou deux fois", r.Key)
			}
			seen[r] = true
		}
	}
	return nil
}

// archipelagoOf is the key of the archipelago of the policy that holds the
// islet n, empty for none.
func (p Policy) archipelagoOf(n Named) string {
	if n.Key == "" {
		return ""
	}
	for _, key := range slices.Sorted(maps.Keys(p.Archipelagos)) {
		if slices.Contains(p.Archipelagos[key].Islets, IsletRef{Key: n.Key, Image: n.Image}) {
			return key
		}
	}
	return ""
}

// ArchipelagoOf gives the archipelago of the islet n, chosen that of the
// person: the archipelago of the policy that holds it; else hers, one of
// hers only, the archipelagos of the policy being fixed; else the first.
func (p Policy) ArchipelagoOf(n Named, chosen string) string {
	if key := p.archipelagoOf(n); key != "" {
		return key
	}
	if !PersonArchipelago(chosen) {
		return DefaultArchipelago
	}
	return chosen
}

// ArchipelagoImposed tells whether the islet n is in an archipelago of the
// policy, which the person may not take it out of.
func (p Policy) ArchipelagoImposed(n Named) bool { return p.archipelagoOf(n) != "" }

// CohabitationOf gives the cohabitation of the archipelago id, chosen that
// of the person: the policy's for one of its own.
func (p Policy) CohabitationOf(id string, chosen Cohabitation) Cohabitation {
	if a, ok := p.Archipelagos[id]; ok {
		return a.Cohabitation
	}
	return chosen
}

// NewArchipelagoKey is a key for the archipelago named name, not yet in
// the policy.
func (p Policy) NewArchipelagoKey(name string) string {
	return newKeyFrom(name, "archipel-", func(key string) bool { _, taken := p.Archipelagos[key]; return taken })
}
