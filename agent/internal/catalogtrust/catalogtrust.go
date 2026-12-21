// Package catalogtrust holds the catalogs of islets this computer trusts
// (ARCHITECTURE.md 12.9), with the key of each publisher, for the person
// open, kept by osixia-atoll-agent in their space, sealed: adding or removing
// one is a reserved function, decided here, never by the interface. Those of this build of Atoll come preinstalled
// (contracts/distribution), as the authorities of a browser: removed, they
// are remembered, and come back only when added again. A publisher has one
// key; a revoked key is never trusted, preinstalled or not.
package catalogtrust

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/strictjson"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/distribution"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// Max bounds the catalogs added beside those preinstalled.
const Max = 16

// Catalog is a catalog trusted. Builtin tells one preinstalled, never
// written in the file: it follows the version of Atoll. Given tells one the
// policy of the person gives (WithGiven), never written in the file either.
type Catalog struct {
	URL       string `json:"url"`
	Publisher string `json:"publisher"`
	Name      string `json:"name"`
	Key       []byte `json:"key"`
	ServerPin string `json:"serverPin,omitempty"`
	Builtin   bool   `json:"-"`
	Given     bool   `json:"-"`
}

var (
	ErrFull      = errors.New("Cet ordinateur fait déjà confiance à assez de catalogues : retirez-en un d’abord.")
	ErrPublisher = errors.New("Cet éditeur a déjà un catalogue sur cet ordinateur.")
	ErrOfficial  = errors.New("Ce catalogue se présente comme un catalogue préinstallé, sans en avoir l’adresse et la clé : il est refusé.")
	ErrKnown     = errors.New("Ce catalogue est déjà sur cet ordinateur.")
	ErrInvalid   = errors.New("Ce catalogue ne peut pas être ajouté : son adresse, son nom ou sa clé ne conviennent pas.")
	// ErrRevoked refuses a catalog whose key is revoked (ARCHITECTURE.md 12.9).
	ErrRevoked = errors.New("La clé de ce catalogue a été révoquée : il n’est plus digne de confiance.")
	ErrUnknown = errors.New("Ce catalogue n’est pas sur cet ordinateur.")

	pinPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	slug       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// revoked tells whether this build of Atoll revokes a key (isletfile,
// ARCHITECTURE.md 12.9); the policy of an organisation is not known here yet.
var revoked = func(key []byte) bool { return isletfile.Revoked(key, nil) }

// builtins are the catalogs of this build (contracts/distribution), those
// that do not hold left out and logged.
var builtins = func() []Catalog {
	var out []Catalog
	for _, d := range distribution.Trusted() {
		key, err := hex.DecodeString(d.Key)
		c := Catalog{URL: d.URL, Publisher: d.Publisher, Name: d.Name, Key: key, Builtin: true}
		if err != nil || c.validate(d.URL == "") != nil {
			log.Printf("catalogtrust: preinstalled catalog %q left out", d.Publisher)
			continue
		}
		out = append(out, c)
	}
	return out
}

// Validate bounds c: an HTTPS address on port 443, a publisher, a name of
// one line, a key of Ed25519.
func (c Catalog) Validate() error { return c.validate(false) }

// validate is Validate, with no address when noURL: a preinstalled
// publisher whose islets come as files only (contracts/distribution).
func (c Catalog) validate(noURL bool) error {
	u, err := url.Parse(c.URL)
	switch {
	case noURL && c.URL != "":
		return ErrInvalid
	case noURL:
	case err != nil, len(c.URL) > 2048, u.Scheme != "https", u.Host == "", u.User != nil, u.Fragment != "", u.RawQuery != "",
		u.Port() != "" && u.Port() != "443", strings.ContainsAny(c.URL, " \\"):
		return ErrInvalid
	case !slug.MatchString(c.Publisher):
		return ErrInvalid
	case c.Name == "" || utf8.RuneCountInString(c.Name) > 64 || strings.TrimSpace(c.Name) != c.Name || strings.IndexFunc(c.Name, unicode.IsControl) >= 0:
		return ErrInvalid
	case c.ServerPin != "" && !pinPattern.MatchString(c.ServerPin):
		return ErrInvalid
	case len(c.Key) != ed25519.PublicKeySize:
		return ErrInvalid
	}
	return nil
}

// same tells c is exactly the preinstalled b.
func (c Catalog) same(b Catalog) bool {
	return c.URL == b.URL && c.Publisher == b.Publisher && slices.Equal(c.Key, b.Key)
}

// List is the catalogs trusted: those preinstalled but the ones removed,
// then those added.
type List struct {
	// keep keeps a change before it counts: in the space of the person,
	// sealed (ARCHITECTURE.md 2.1).
	keep    func(File) error
	mu      sync.Mutex
	list    []Catalog
	removed []string
}

// File keeps the catalogs a person added and the publishers of the
// preinstalled catalogs they removed (ARCHITECTURE.md 12.9): in their
// space, sealed by osixia-atoll-agent, and in an export.
type File struct {
	Version  int       `json:"version"`
	Catalogs []Catalog `json:"catalogs,omitempty"`
	Removed  []string  `json:"removed,omitempty"`
}

// Version is that of File.
const Version = 1

// MaxFile bounds a File encoded.
const MaxFile = 64 << 10

// Decode reads a File strictly: known fields only, its version, at most Max
// catalogs and Max publishers removed, each catalog valid, no address nor
// publisher twice. A catalog that takes a preinstalled publisher or address
// is left out by New, the preinstalled catalogs following the version of
// Atoll.
func Decode(b []byte) (File, error) {
	invalid := errors.New("catalogtrust: invalid file")
	var f File
	if len(b) > MaxFile {
		return File{}, invalid
	}
	if err := strictjson.Unmarshal(b, &f); err != nil || f.Version != Version || len(f.Catalogs) > Max || len(f.Removed) > Max {
		return File{}, invalid
	}
	for i, p := range f.Removed {
		if !slug.MatchString(p) || slices.Contains(f.Removed[:i], p) {
			return File{}, invalid
		}
	}
	for i, c := range f.Catalogs {
		if c.ServerPin == "" || c.Validate() != nil || slices.ContainsFunc(f.Catalogs[:i], func(k Catalog) bool { return k.URL == c.URL || k.Publisher == c.Publisher }) {
			return File{}, invalid
		}
	}
	return f, nil
}

// Encode gives f as Decode reads it.
func (f File) Encode() ([]byte, error) {
	f.Version = Version
	return json.Marshal(f)
}

// Empty tells f adds nothing and removes nothing.
func (f File) Empty() bool { return len(f.Catalogs) == 0 && len(f.Removed) == 0 }

// active are the preinstalled catalogs not removed. The caller holds l.mu.
func (l *List) active() []Catalog {
	return slices.DeleteFunc(builtins(), func(c Catalog) bool { return slices.Contains(l.removed, c.Publisher) })
}

// List gives the catalogs trusted: those preinstalled, then those added, in
// the order they were added.
func (l *List) List() []Catalog {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Catalog
	for _, c := range append(l.active(), l.list...) {
		// Its key revoked, the catalog is no longer trusted, nor shown; an
		// added one is forgotten by the next catalog added.
		if revoked(c.Key) {
			continue
		}
		c.Key = slices.Clone(c.Key)
		out = append(out, c)
	}
	return out
}

// conflict refuses c beside the preinstalled catalogs and list: an address
// or a publisher twice, or a publisher that a preinstalled catalog holds,
// even removed. The caller holds l.mu.
func (l *List) conflict(c Catalog, list []Catalog) error {
	// Those of this build without a key yet, and that of development,
	// absent here, keep their publisher and their address all the same.
	if c.Publisher == distribution.Development.Publisher {
		return ErrOfficial
	}
	for _, b := range distribution.Catalogs {
		if c.Publisher == b.Publisher || b.URL != "" && policy.SameCatalogAddress(c.URL, b.URL) {
			return ErrOfficial
		}
	}
	for _, b := range builtins() {
		if c.Publisher == b.Publisher || b.URL != "" && policy.SameCatalogAddress(c.URL, b.URL) {
			return ErrOfficial
		}
	}
	for _, k := range list {
		switch {
		case policy.SameCatalogAddress(k.URL, c.URL):
			return ErrKnown
		case k.Publisher == c.Publisher:
			return ErrPublisher
		}
	}
	return nil
}

// Add trusts c, written before it counts. Exactly a preinstalled catalog
// removed, it comes back.
func (l *List) Add(c Catalog) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if revoked(c.Key) {
		return ErrRevoked
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := slices.IndexFunc(builtins(), c.same); i >= 0 {
		if !slices.Contains(l.removed, c.Publisher) {
			return ErrKnown
		}
		removed := slices.DeleteFunc(slices.Clone(l.removed), func(p string) bool { return p == c.Publisher })
		if err := l.save(l.list, removed); err != nil {
			return err
		}
		l.removed = removed
		return nil
	}
	// Those whose key was revoked are forgotten: their publisher may come
	// back with a new key.
	kept := slices.DeleteFunc(slices.Clone(l.list), func(k Catalog) bool { return revoked(k.Key) })
	if err := l.conflict(c, kept); err != nil {
		return err
	}
	if c.ServerPin == "" {
		return ErrInvalid
	}
	if len(kept) >= Max {
		return ErrFull
	}
	c.Key, c.Builtin = slices.Clone(c.Key), false
	next := append(kept, c)
	if err := l.save(next, l.removed); err != nil {
		return err
	}
	l.list = next
	return nil
}

// Remove no longer trusts the catalog at address; preinstalled, it is
// remembered as removed.
func (l *List) Remove(address string) error {
	if address == "" {
		// A publisher without a catalog is not removed by its address.
		return ErrUnknown
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := slices.IndexFunc(l.active(), func(c Catalog) bool { return c.URL == address }); i >= 0 {
		removed := append(slices.Clone(l.removed), l.active()[i].Publisher)
		if err := l.save(l.list, removed); err != nil {
			return err
		}
		l.removed = removed
		return nil
	}
	i := slices.IndexFunc(l.list, func(c Catalog) bool { return c.URL == address })
	if i < 0 {
		return ErrUnknown
	}
	next := slices.Delete(slices.Clone(l.list), i, i+1)
	if err := l.save(next, l.removed); err != nil {
		return err
	}
	l.list = next
	return nil
}

// New is the list f gives: the catalogs it adds and the publishers of the
// preinstalled ones it removes, checked as when added; one that does not
// fit (an official publisher, twice the same, beyond Max) is left out, and
// told. keep, when set, keeps a change before it counts.
func New(f File, keep func(File) error) (*List, []error) {
	l := &List{keep: keep}
	var left []error
	for _, p := range f.Removed {
		if slug.MatchString(p) && !slices.Contains(l.removed, p) && len(l.removed) < Max {
			l.removed = append(l.removed, p)
		}
	}
	for _, c := range f.Catalogs {
		if err := c.Validate(); err != nil {
			left = append(left, fmt.Errorf("%s: %w", c.URL, err))
			continue
		}
		if err := l.conflict(c, l.list); err != nil || len(l.list) >= Max {
			left = append(left, fmt.Errorf("%s: %v", c.URL, err))
			continue
		}
		c.Builtin = false
		l.list = append(l.list, c)
	}
	return l, left
}

// File gives what the list adds and removes.
func (l *List) File() File {
	l.mu.Lock()
	defer l.mu.Unlock()
	return file(l.list, l.removed)
}

func file(list []Catalog, removed []string) File {
	f := File{Version: Version, Removed: slices.Clone(removed)}
	for _, c := range list {
		c.Key = slices.Clone(c.Key)
		f.Catalogs = append(f.Catalogs, c)
	}
	return f
}

// save keeps list and removed by keep; without, in memory only.
func (l *List) save(list []Catalog, removed []string) error {
	if l.keep == nil {
		return nil
	}
	return l.keep(file(list, removed))
}

// WithGiven gives the catalogs trusted for a person: fixed, those of the
// whole computer (preinstalled, or those of the organisation); then given,
// the private catalogs her policy gives, also of the organisation; then
// own, those she added (ARCHITECTURE.md 12.9). A catalog given that is not
// valid, whose key is revoked, or that takes the publisher or the address
// of a preinstalled catalog, even removed, or of one of fixed, is left out;
// one of own with the publisher or the address of a given one gives way to
// it, one publisher having one catalog.
func WithGiven(fixed, given, own []Catalog) []Catalog {
	out := slices.Clone(fixed)
	l := &List{}
	var kept []Catalog
	for _, c := range given {
		if c.Validate() != nil || revoked(c.Key) || l.conflict(c, append(slices.Clone(fixed), kept...)) != nil {
			log.Printf("catalogtrust: catalog %q of the policy left out", c.Publisher)
			continue
		}
		c.Key, c.Builtin, c.Given = slices.Clone(c.Key), false, true
		kept = append(kept, c)
	}
	out = append(out, kept...)
	for _, c := range own {
		if slices.ContainsFunc(kept, func(g Catalog) bool { return g.Publisher == c.Publisher || policy.SameCatalogAddress(g.URL, c.URL) }) {
			continue
		}
		out = append(out, c)
	}
	return out
}
