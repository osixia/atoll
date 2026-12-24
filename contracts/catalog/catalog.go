// Package catalog reads the catalog of a publisher of islets (ARCHITECTURE.md
// 12.9): a strict JSON index of its bases and islets, where to download each,
// in parts and from mirrors, signed by its key, Ed25519 over a domain prefix
// and the exact bytes, in a detached signature (catalog.sig). A catalog only
// finds files: each file still carries its own signed manifest, checked at
// its import, and a part or a whole that does not match its print is refused.
// It comes from outside and is never trusted until verified.
package catalog

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/strictjson"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/isletfile"
)

const (
	// Format is the version of the catalog this package reads.
	Format = 1
	// MaxSize bounds the catalog file, in bytes.
	MaxSize = 1 << 20
	// MaxItems, MaxParts and MaxMirrors bound its lists.
	MaxItems   = 1000
	MaxParts   = 256
	MaxMirrors = 4
	// MaxPart bounds a part, 1 GiB, the size the tool cuts at: a file on any
	// USB key, FAT32 included, and at most a part downloaded again when one
	// arrives damaged; 256 parts hold the largest disk of an islet.
	MaxPart = 1 << 30

	// File and SignatureFile are the names of a catalog and of its signature
	// in a folder, on a server or a USB key.
	File          = "catalog.json"
	SignatureFile = "catalog.sig"
	PublicFile    = "catalog.pub"

	signatureSize   = 8 + ed25519.SignatureSize
	signatureDomain = "osixia-atoll-catalog-v1\x00"
)

// Catalog is the index of a publisher.
type Catalog struct {
	Format int `json:"format"`
	// Publisher is who signs it, as in the manifests of its islets.
	Publisher string    `json:"publisher"`
	Name      string    `json:"name"`
	Generated time.Time `json:"generated"`
	Items     []Item    `json:"items"`
}

// Item is an islet to download: what the person reads, the file whole (its
// size and print), its parts in order, the print of its disk, which the
// islets over it name (isletfile.Parent), and, for a layer, the islet it is
// over (ARCHITECTURE.md 12.9).
type Item struct {
	ID string `json:"id"`
	// Islet is the name its publisher gives the islet in its signed
	// manifest (isletfile.Publisher.Islet), by which a policy names it
	// (osixia/internet); the import checks the file gives it. Empty in a
	// catalog made before it: such an islet cannot be found by a policy.
	Islet        string            `json:"islet,omitempty"`
	Name         string            `json:"name"`
	Description  string            `json:"description,omitempty"`
	Version      string            `json:"version"`
	System       string            `json:"system"`
	Architecture string            `json:"architecture"`
	Size         int64             `json:"size"`
	SHA256       string            `json:"sha256"`
	Disk         string            `json:"disk,omitempty"`
	From         *isletfile.Parent `json:"from,omitempty"`
	// Limits are what its file keeps its person from doing with it, told
	// before it is added; the import checks the file forbids no more.
	isletfile.Limits
	// Recipe is the print of the recipe it was built from, by which the tool
	// knows what changed (ARCHITECTURE.md 12.9); empty for a file made by
	// hand. Tags are the names its publisher gives this version, each on
	// one version of the item at most; the last version of an item is its
	// latest, never named.
	Recipe string   `json:"recipe,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	Parts  []Part   `json:"parts"`
}

// Latest is the tag of the last version of each item, never written.
const Latest = "latest"

// MaxTags bounds the tags of an item.
const MaxTags = 16

// Part is a piece of a file, in order: its size, its print, and the
// addresses it may be downloaded from, the first tried first.
type Part struct {
	Size   int64    `json:"size"`
	SHA256 string   `json:"sha256"`
	URLs   []string `json:"urls"`
}

var (
	ErrUnsigned     = errors.New("catalog: not signed by a trusted key")
	ErrBadSignature = errors.New("catalog: bad signature")

	slugPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$`)
	// TagPattern is a tag: as a version, lowercase.
	TagPattern = regexp.MustCompile(`^[0-9a-z][0-9a-z.+-]{0,31}$`)
)

// Parse checks the signature of raw by one of keys, then reads it strictly:
// an unsigned catalog, or one signed by an unknown key, is refused, as one
// whose key does not speak for its publisher.
func Parse(raw, signature []byte, keys []isletfile.Key) (Catalog, error) {
	return parse(raw, signature, keys, false)
}

// ParseCandidate reads a catalog signed by public, a key the person gave
// before trusting it: the catalog names its publisher, which the caller
// shows before anything is trusted.
func ParseCandidate(raw, signature []byte, public ed25519.PublicKey) (Catalog, error) {
	return parse(raw, signature, []isletfile.Key{{Public: public}}, true)
}

func parse(raw, signature []byte, keys []isletfile.Key, anyPublisher bool) (Catalog, error) {
	if len(raw) > MaxSize {
		return Catalog{}, errors.New("catalog: too large")
	}
	key, err := verify(raw, signature, keys)
	if err != nil {
		return Catalog{}, err
	}
	var c Catalog
	if err := strictjson.Unmarshal(raw, &c); err != nil {
		return Catalog{}, fmt.Errorf("catalog: %w", errors.Join(err, errors.New("invalid")))
	}
	if err := c.Validate(); err != nil {
		return Catalog{}, fmt.Errorf("catalog: %w", err)
	}
	if !anyPublisher && c.Publisher != key.Publisher {
		return Catalog{}, fmt.Errorf("%w: the key does not speak for this publisher", ErrBadSignature)
	}
	return c, nil
}

// Validate bounds every value; the bases an islet names must be in the
// catalog, or already on the computer, which the importer tells.
func (c Catalog) Validate() error {
	switch {
	case c.Format != Format:
		return fmt.Errorf("format %d", c.Format)
	case !slugPattern.MatchString(c.Publisher):
		return errors.New("publisher")
	case !validText(c.Name, 64) || c.Name == "":
		return errors.New("name")
	case c.Generated.IsZero():
		return errors.New("generated")
	case len(c.Items) > MaxItems:
		return errors.New("too many items")
	}
	ids, tags := map[string]bool{}, map[string]bool{}
	for i, it := range c.Items {
		if err := it.validate(); err != nil {
			return fmt.Errorf("item %d: %w", i, err)
		}
		key := it.ID + "@" + it.Architecture + "@" + it.Version
		if ids[key] {
			return fmt.Errorf("item %d: given twice", i)
		}
		ids[key] = true
		for _, tag := range it.Tags {
			if tags[it.ID+"@"+it.Architecture+":"+tag] {
				return fmt.Errorf("item %d: tag %s on two versions", i, tag)
			}
			tags[it.ID+"@"+it.Architecture+":"+tag] = true
		}
	}
	return nil
}

// Tagged gives the index of the version of the item that tag names: its
// last for Latest, -1 for none. match picks the item, by its ID or the name
// a policy gives it.
func (c Catalog) Tagged(architecture string, match func(Item) bool, tag string) int {
	found := -1
	for i, it := range c.Items {
		if it.Architecture != architecture || !match(it) {
			continue
		}
		if tag == Latest || slicesContains(it.Tags, tag) {
			found = i
		}
	}
	return found
}

// ParentIndex finds the exact base used at import, independently of tags.
// A layer cannot use a disk built for another architecture.
func (c Catalog) ParentIndex(it Item) int {
	if it.From != nil {
		for i, b := range c.Items {
			if b.Architecture == it.Architecture && b.Disk == it.From.SHA256 && b.Name == it.From.Name && b.Version == it.From.Version {
				return i
			}
		}
	}
	return -1
}

func (it Item) validate() error {
	switch {
	case !slugPattern.MatchString(it.ID):
		return errors.New("id")
	case it.Islet != "" && !slugPattern.MatchString(it.Islet):
		return errors.New("islet")
	case !validText(it.Name, 64) || it.Name == "":
		return errors.New("name")
	case !validText(it.Description, 280):
		return errors.New("description")
	case !versionPattern.MatchString(it.Version):
		return errors.New("version")
	case it.System != "linux" && it.System != "windows":
		return errors.New("system")
	case !ValidArchitecture(it.Architecture):
		return errors.New("architecture")
	case it.Size <= 0 || it.Size > isletfile.MaxDisk+isletfile.MaxManifest+1<<20:
		return errors.New("size")
	case !sha256Pattern.MatchString(it.SHA256):
		return errors.New("sha256")
	case it.Disk != "" && !sha256Pattern.MatchString(it.Disk):
		return errors.New("disk")
	case it.From != nil && (!sha256Pattern.MatchString(it.From.SHA256) || !versionPattern.MatchString(it.From.Version) || !validText(it.From.Name, 64) || it.From.Capacity <= 0):
		return errors.New("from")
	case it.Recipe != "" && !sha256Pattern.MatchString(it.Recipe):
		return errors.New("recipe")
	case len(it.Tags) > MaxTags:
		return errors.New("tags")
	case len(it.Parts) == 0 || len(it.Parts) > MaxParts:
		return errors.New("parts")
	}
	seen := map[string]bool{}
	for _, tag := range it.Tags {
		if !TagPattern.MatchString(tag) || tag == Latest || seen[tag] {
			return fmt.Errorf("tag %q", tag)
		}
		seen[tag] = true
	}
	var total int64
	for _, p := range it.Parts {
		if p.Size <= 0 || p.Size > MaxPart || !sha256Pattern.MatchString(p.SHA256) || len(p.URLs) == 0 || len(p.URLs) > MaxMirrors {
			return errors.New("part")
		}
		for _, u := range p.URLs {
			if !validURL(u) {
				return fmt.Errorf("address %q", u)
			}
		}
		total += p.Size
	}
	if total != it.Size {
		return errors.New("parts do not make the file")
	}
	return nil
}

// BesideName is the name a part has beside its catalog, its relative
// address, a plain file name.
func (p Part) BesideName() (string, bool) {
	for _, u := range p.URLs {
		ref, err := url.Parse(u)
		if err != nil || ref.Scheme != "" || ref.Host != "" {
			continue
		}
		name := path.Clean(ref.Path)
		if name == path.Base(name) && name != "." && name != ".." && !strings.HasPrefix(name, ".") {
			return name, true
		}
	}
	return "", false
}

// validURL admits an HTTPS address, or one relative to the catalog, as on a
// USB key: never another scheme, credentials or a parent folder.
func validURL(s string) bool {
	if len(s) > 2048 || !utf8.ValidString(s) || strings.ContainsAny(s, " \\") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "" && u.Host == "" {
		return u.Path != "" && !strings.HasPrefix(u.Path, "/") && !slicesContains(strings.Split(u.Path, "/"), "..")
	}
	return u.Scheme == "https" && u.Host != ""
}

func slicesContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// validText accepts a line of at most max characters, without control
// characters or spaces around it.
func validText(s string, max int) bool {
	if utf8.RuneCountInString(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

func verify(raw, sig []byte, keys []isletfile.Key) (*isletfile.Key, error) {
	if len(sig) != signatureSize {
		return nil, ErrUnsigned
	}
	id, signature := sig[:8], sig[8:]
	for i := range keys {
		want := isletfile.KeyID(keys[i].Public)
		if !bytes.Equal(id, want[:]) {
			continue
		}
		if len(keys[i].Public) != ed25519.PublicKeySize || !ed25519.Verify(keys[i].Public, append([]byte(signatureDomain), raw...), signature) {
			return nil, ErrBadSignature
		}
		return &keys[i], nil
	}
	return nil, ErrUnsigned
}

// Sign gives the signature of the catalog raw by key, catalog.sig.
func Sign(raw []byte, key ed25519.PrivateKey) []byte {
	id := isletfile.KeyID(key.Public().(ed25519.PublicKey))
	return append(id[:], ed25519.Sign(key, append([]byte(signatureDomain), raw...))...)
}

// ValidArchitecture lists catalog variants, independently of qualified execution.
func ValidArchitecture(architecture string) bool {
	return architecture == "amd64" || architecture == "arm64"
}
