package builder

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// CatalogOptions are the choices of a catalog: who publishes it, signed by
// Key, and the addresses its files will be at, each a folder: the parts are
// named after their file, the first address tried first. Without any, the
// parts are named relative to the catalog, as on a USB key.
type CatalogOptions struct {
	Publisher string
	Name      string
	Key       ed25519.PrivateKey
	Mirrors   []string
	Personal  []string
}

// MakeCatalog makes the signed catalog of the islet files of dir
// (ARCHITECTURE.md 12.9): each file whole or, beyond catalog.MaxPart, in
// parts beside it (file.atoll.0, .1…), then catalog.json, catalog.pub and catalog.sig
// in dir, ready to be copied where Mirrors say. Each file is read as Atoll
// reads it: one that Atoll would refuse is not listed.
func MakeCatalog(dir string, o CatalogOptions) (catalog.Catalog, error) {
	if o.Key == nil {
		return catalog.Catalog{}, errors.New("Un catalogue se signe : donnez une clé.")
	}
	for _, m := range o.Mirrors {
		if u, err := url.Parse(m); err != nil || u.Scheme != "https" || u.Host == "" {
			return catalog.Catalog{}, fmt.Errorf("Une adresse de catalogue doit être en https : %s", m)
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, "*"+isletfile.Extension))
	if err != nil {
		return catalog.Catalog{}, err
	}
	slices.Sort(files)
	c := catalog.Catalog{Format: catalog.Format, Publisher: o.Publisher, Name: o.Name, Generated: time.Now().UTC().Truncate(time.Second), Items: []catalog.Item{}}
	for _, path := range files {
		item, err := catalogItem(path, "", o.Mirrors)
		if err != nil {
			return catalog.Catalog{}, fmt.Errorf("%s : %w", filepath.Base(path), err)
		}
		if slices.Contains(o.Personal, item.ID) {
			item.Storage = catalog.StoragePersonal
		}
		c.Items = append(c.Items, item)
	}
	for _, id := range o.Personal {
		if !slices.ContainsFunc(c.Items, func(it catalog.Item) bool { return it.ID == id }) {
			return catalog.Catalog{}, fmt.Errorf("Image personnelle inconnue : %s", id)
		}
	}
	if err := c.Validate(); err != nil {
		return catalog.Catalog{}, fmt.Errorf("Ce catalogue n’a pas pu être décrit : %w", err)
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return catalog.Catalog{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, catalog.File), raw, 0o644); err != nil {
		return catalog.Catalog{}, err
	}
	if err := writePublicKey(dir, o.Key.Public().(ed25519.PublicKey)); err != nil {
		return catalog.Catalog{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, catalog.SignatureFile), catalog.Sign(raw, o.Key), 0o644); err != nil {
		return catalog.Catalog{}, err
	}
	return c, nil
}

// catalogItem describes the file at path, its parts written beside it when
// it is too large for one; id, empty, comes from its name.
func catalogItem(path, id string, mirrors []string) (catalog.Item, error) {
	f, err := os.Open(path)
	if err != nil {
		return catalog.Item{}, err
	}
	defer f.Close()
	file, err := isletfile.Open(f, nil)
	if err != nil {
		return catalog.Item{}, fmt.Errorf("fichier refusé : %w", err)
	}
	m := file.Manifest
	if _, err := io.Copy(io.Discard, file.Disk()); err != nil {
		return catalog.Item{}, err
	}
	if err := file.Finish(); err != nil {
		return catalog.Item{}, fmt.Errorf("fichier refusé : %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return catalog.Item{}, err
	}
	whole := sha256.New()
	name := filepath.Base(path)
	if id == "" {
		id = slugOf(strings.TrimSuffix(name, isletfile.Extension))
	}
	item := catalog.Item{ID: id, Name: m.Name, Description: m.Description, Version: m.Version, System: m.System, Architecture: m.Architecture, From: m.From}
	// The name a policy finds it by, that of its manifest, which the
	// signature covers: read without keys, the file names nobody, the
	// manifest itself still does.
	if named, err := isletfile.ParseManifest(file.Raw); err == nil && named.Publisher != nil {
		item.Islet = named.Publisher.Islet
	}
	item.Disk = m.Disk.SHA256
	info, err := f.Stat()
	if err != nil {
		return catalog.Item{}, err
	}
	item.Size = info.Size()
	split := info.Size() > catalog.MaxPart
	for n := 0; ; n++ {
		part := sha256.New()
		partName := name
		var out io.Writer = io.Discard
		var partFile *os.File
		if split {
			partName = fmt.Sprintf("%s.%d", name, n)
			if partFile, err = os.Create(filepath.Join(filepath.Dir(path), partName)); err != nil {
				return catalog.Item{}, err
			}
			out = partFile
		}
		size, err := io.Copy(io.MultiWriter(whole, part, out), io.LimitReader(f, catalog.MaxPart))
		if partFile != nil {
			if closeErr := partFile.Close(); err == nil {
				err = closeErr
			}
		}
		if err != nil {
			return catalog.Item{}, err
		}
		if size == 0 {
			if partFile != nil {
				_ = os.Remove(partFile.Name())
			}
			break
		}
		p := catalog.Part{Size: size, SHA256: hex.EncodeToString(part.Sum(nil))}
		for _, mirror := range mirrors {
			p.URLs = append(p.URLs, strings.TrimSuffix(mirror, "/")+"/"+url.PathEscape(partName))
		}
		// Its name beside the catalog, last: the same catalog, the same
		// signature, read on a USB key.
		if len(p.URLs) < catalog.MaxMirrors {
			p.URLs = append(p.URLs, url.PathEscape(partName))
		}
		item.Parts = append(item.Parts, p)
		if size < catalog.MaxPart {
			break
		}
	}
	item.SHA256 = hex.EncodeToString(whole.Sum(nil))
	return item, nil
}

func writePublicKey(dir string, public ed25519.PublicKey) error {
	if len(public) != ed25519.PublicKeySize {
		return catalog.ErrUnsigned
	}
	return os.WriteFile(filepath.Join(dir, catalog.PublicFile), []byte(hex.EncodeToString(public)), 0644)
}
