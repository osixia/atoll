package builder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Mirror copies the signed catalog and the files of the requested islets
// (all by default) into dir (ARCHITECTURE.md 12.9): a key for a computer without
// Internet, or the server of an organisation. The catalog must be signed by
// one of keys, or by candidate, a key given for it; each part is checked
// against its print before it is kept, and one already there and whole is
// not downloaded again. The catalog is written as it was signed: each part
// under the name it gives beside it, which Atoll reads on a key.
func (s *Store) Mirror(ctx context.Context, address, dir string, keys []isletfile.Key, candidate []byte, log io.Writer, selectors ...string) (catalog.Catalog, error) {
	base, err := CheckURL(address)
	if err != nil {
		return catalog.Catalog{}, err
	}
	if onAtoll(ctx) {
		return catalog.Catalog{}, errors.New("Sur un poste Atoll, cet ordinateur ne télécharge rien lui-même : faites la copie sur un autre ordinateur.")
	}
	raw, err := s.small(ctx, base, catalog.MaxSize)
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("Le catalogue n’a pas pu être lu : %w", err)
	}
	sigURL := base.ResolveReference(&url.URL{Path: catalog.SignatureFile})
	sig, err := s.small(ctx, sigURL, 128)
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("La signature du catalogue n’a pas pu être lue : %w", err)
	}
	var c catalog.Catalog
	if candidate != nil {
		c, err = catalog.ParseCandidate(raw, sig, candidate)
	} else {
		c, err = catalog.Parse(raw, sig, keys)
	}
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("Ce catalogue n’a pas la signature attendue : %w", err)
	}
	items, err := mirrorItems(c, selectors)
	if err != nil {
		return catalog.Catalog{}, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return catalog.Catalog{}, err
	}
	for _, it := range items {
		for i, p := range it.Parts {
			name, ok := p.BesideName()
			if !ok {
				return catalog.Catalog{}, fmt.Errorf("%s : ce catalogue ne nomme pas ses fichiers à côté de lui, il ne se lit pas sur une clé.", it.ID)
			}
			target := filepath.Join(dir, name)
			if whole(target, p) {
				fmt.Fprintf(log, "osixia-atoll-islet: %s déjà là\n", name)
				continue
			}
			fmt.Fprintf(log, "osixia-atoll-islet: %s (%s, partie %d sur %d)\n", name, it.Name, i+1, len(it.Parts))
			if err := s.part(ctx, base, p, target); err != nil {
				return catalog.Catalog{}, fmt.Errorf("%s : %w", name, err)
			}
		}
	}
	if candidate == nil {
		for _, k := range keys {
			if k.Publisher == c.Publisher {
				if _, err := catalog.ParseCandidate(raw, sig, k.Public); err == nil {
					candidate = k.Public
					break
				}
			}
		}
	}
	if err := writePublicKey(dir, candidate); err != nil {
		return catalog.Catalog{}, err
	}
	// Publish the original bytes only after every requested part is ready.
	if err := os.WriteFile(filepath.Join(dir, catalog.SignatureFile), sig, 0o644); err != nil {
		return catalog.Catalog{}, err
	}
	return c, os.WriteFile(filepath.Join(dir, catalog.File), raw, 0o644)
}

// Resolve dependencies before touching the destination. Each index is
// copied once, even when several selected islets use the same base.
func mirrorItems(c catalog.Catalog, selectors []string) ([]catalog.Item, error) {
	if len(selectors) == 0 {
		return c.Items, nil
	}
	selected := make([]bool, len(c.Items))
	seen := make(map[string]bool)
	for _, selector := range selectors {
		if seen[selector] {
			continue
		}
		seen[selector] = true
		id, tag, tagged := strings.Cut(selector, ":")
		if tagged && !catalog.TagPattern.MatchString(tag) {
			return nil, fmt.Errorf("Étiquette incorrecte pour %q. Utilisez ID ou ID:TAG.", selector)
		}
		found := false
		// Tagged resolves latest in publication order for each architecture.
		architectures := make(map[string]bool)
		for i, it := range c.Items {
			if it.ID != id {
				continue
			}
			if !tagged {
				selected[i], found = true, true
				continue
			}
			if architectures[it.Architecture] {
				continue
			}
			architectures[it.Architecture] = true
			index := c.Tagged(it.Architecture, func(item catalog.Item) bool { return item.ID == id }, tag)
			if index >= 0 {
				selected[index], found = true, true
			}
		}
		if !found {
			return nil, fmt.Errorf("Aucun îlot ne correspond à %q dans ce catalogue.", selector)
		}
	}
	// Cache the parent index, including -1 for a base. Walk the whole
	// chain for each root so a shared suffix still counts toward MaxChain.
	parents := make(map[int]int)
	for i, it := range c.Items {
		if !selected[i] {
			continue
		}
		for n, j := 0, i; j >= 0; n++ {
			if n > isletfile.MaxChain {
				return nil, fmt.Errorf("%s : les bases forment une boucle ou sont trop nombreuses.", it.ID)
			}
			parent, seen := parents[j]
			if !seen {
				item := c.Items[j]
				parent = c.ParentIndex(item)
				if parent < 0 && item.From != nil {
					return nil, fmt.Errorf("%s : la base « %s » (version %s, %s) manque dans le catalogue.", item.ID, item.From.Name, item.From.Version, item.Architecture)
				}
				parents[j] = parent
			}
			j = parent
		}
	}
	items := make([]catalog.Item, 0, len(parents))
	for i, it := range c.Items {
		if _, ok := parents[i]; ok {
			items = append(items, it)
		}
	}
	return items, nil
}

// mirrorClient and onAtoll are replaced in tests.
var (
	mirrorClient = client
	onAtoll      = func(ctx context.Context) bool { atoll, _, _ := Network(ctx); return atoll }
)

// whole tells that the file at path is the part p.
func whole(path string, p catalog.Part) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.Size() != p.Size {
		return false
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return false
	}
	return hex.EncodeToString(sum.Sum(nil)) == p.SHA256
}

// part downloads p from its addresses in order, the first that gives it
// whole and right, into target, by a rename.
func (s *Store) part(ctx context.Context, base *url.URL, p catalog.Part, target string) error {
	var last error
	for _, raw := range p.URLs {
		ref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		u, err := CheckURL(base.ResolveReference(ref).String())
		if err != nil {
			continue
		}
		tmp := target + ".part"
		f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		size, err := download(ctx, mirrorClient(), u, uint64(p.Size), f, func(DownloadProgress) error { return nil })
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil && (int64(size) != p.Size || !whole(tmp, p)) {
			err = errors.New("ce qui est venu ne correspond pas au catalogue")
		}
		if err != nil {
			os.Remove(tmp)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			last = err
			continue
		}
		return os.Rename(tmp, target)
	}
	if last == nil {
		last = errors.New("aucune adresse")
	}
	return last
}

// small downloads a small file whole, refused beyond max.
func (s *Store) small(ctx context.Context, u *url.URL, max uint64) ([]byte, error) {
	var b memory
	size, err := download(ctx, mirrorClient(), u, max, &b, func(DownloadProgress) error { return nil })
	if err != nil {
		return nil, err
	}
	return b.data[:size], nil
}

// memory is an io.WriterAt in memory.
type memory struct{ data []byte }

func (m *memory) WriteAt(p []byte, off int64) (int, error) {
	if end := int(off) + len(p); end > len(m.data) {
		m.data = append(m.data, make([]byte, end-len(m.data))...)
	}
	return copy(m.data[off:], p), nil
}
