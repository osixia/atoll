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
	"path"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Mirror copies the catalog published at address, and every file it
// lists, into dir (ARCHITECTURE.md 12.9): a USB key for a computer without
// Internet, or the server of an organisation. The catalog must be signed by
// one of keys, or by candidate, a key given for it; each part is checked
// against its print before it is kept, and one already there and whole is
// not downloaded again. The catalog is written as it was signed: each part
// under the name it gives beside it, which Atoll reads on a key.
func (s *Store) Mirror(ctx context.Context, address, dir string, keys []isletfile.Key, candidate []byte, log io.Writer) (catalog.Catalog, error) {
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
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return catalog.Catalog{}, err
	}
	for _, it := range c.Items {
		for i, p := range it.Parts {
			name, ok := besideName(p)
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
	// The catalog last: on a key copied in the middle, nothing names a file
	// that is not there.
	if err := os.WriteFile(filepath.Join(dir, catalog.SignatureFile), sig, 0o644); err != nil {
		return catalog.Catalog{}, err
	}
	return c, os.WriteFile(filepath.Join(dir, catalog.File), raw, 0o644)
}

// mirrorClient and onAtoll are replaced in tests.
var (
	mirrorClient = client
	onAtoll      = func(ctx context.Context) bool { atoll, _, _ := Network(ctx); return atoll }
)

// besideName is the name a part has beside its catalog, its relative
// address, a plain file name.
func besideName(p catalog.Part) (string, bool) {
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
