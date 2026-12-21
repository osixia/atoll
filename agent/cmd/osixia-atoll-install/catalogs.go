package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/distribution"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
)

// A catalogue is only staged here. The agent determines who may read it
// from the keys in force at that time. Disk inspection belongs to import.
type catalogCopy struct {
	root     *os.Root
	raw, sig []byte
	parts    map[string]catalog.Part
}

type catalogSources struct {
	copies    []catalogCopy
	mounts    []string
	sequences map[string]int64
	scanErr   error // Defer catalogue errors until after the repair path.
}

func (s *catalogSources) close() {
	for _, c := range s.copies {
		c.root.Close()
	}
	for _, dir := range s.mounts {
		unmount(dir)
		os.Remove(dir)
	}
}

func (s *catalogSources) present() error {
	for path, seq := range s.sequences {
		if seq <= 0 || readInt(path) != seq {
			return errors.New("catalogue key removed or replaced")
		}
	}
	return nil
}

// Follow the same layout as keptCatalogs.list, with a bounded directory
// read. Keep the original open folders until the copy is complete.
func (s *catalogSources) scan(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(4097)
	f.Close()
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) > 4096 {
		return errors.New("too many entries on catalogue medium")
	}
	names := []string{"."}
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names[1:])
	for _, name := range names {
		_, err := root.Lstat(filepath.Join(name, catalog.File))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if len(s.copies) >= installmedia.MaxKeptCatalogs {
			return errors.New("too many catalogues")
		}
		r, err := root.OpenRoot(name)
		if err != nil {
			return err
		}
		c := catalogCopy{root: r}
		if err := c.prepare(); err != nil {
			r.Close()
			return fmt.Errorf("catalogue %q: %w", name, err)
		}
		s.copies = append(s.copies, c)
	}
	return nil
}

func (c *catalogCopy) open(name string) (*os.File, error) {
	// Root confines symlinks to the folder but can still resolve them.
	// Require a direct regular file and check that we opened that file.
	before, err := c.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%q: not a regular file", name)
	}
	f, err := c.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(before, st) {
		f.Close()
		return nil, fmt.Errorf("%q: not a regular file", name)
	}
	return f, nil
}

func (c *catalogCopy) read(name string, max int64) ([]byte, error) {
	f, err := c.open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%q too large", name)
	}
	return b, err
}

// A mirror supplies the publisher's public key. It checks consistency
// only and is never installed as a trusted key.
func (c *catalogCopy) parse() (catalog.Catalog, error) {
	pub, err := c.read(catalog.PublicFile, 64)
	if errors.Is(err, fs.ErrNotExist) {
		var keys []isletfile.Key
		for _, d := range distribution.Trusted() {
			key, err := hex.DecodeString(d.Key)
			if err != nil {
				return catalog.Catalog{}, err
			}
			keys = append(keys, isletfile.Key{Publisher: d.Publisher, Public: key})
		}
		return catalog.Parse(c.raw, c.sig, isletfile.Trusted(keys, nil))
	}
	if err != nil {
		return catalog.Catalog{}, err
	}
	key, err := hex.DecodeString(string(pub))
	if err != nil || len(pub) != 64 || isletfile.Revoked(key, nil) {
		return catalog.Catalog{}, catalog.ErrBadSignature
	}
	return catalog.ParseCandidate(c.raw, c.sig, key)
}

var isletPart = regexp.MustCompile(`(?i)\.atoll(\.[0-9]{1,4})?$`)

func (c *catalogCopy) prepare() error {
	var err error
	if c.raw, err = c.read(catalog.File, catalog.MaxSize); err != nil {
		return err
	}
	if c.sig, err = c.read(catalog.SignatureFile, 128); err != nil {
		return err
	}
	index, err := c.parse()
	if err != nil {
		return err
	}
	c.parts = make(map[string]catalog.Part)
	for _, item := range index.Items {
		found := 0
		for _, p := range item.Parts {
			name, ok := p.BesideName()
			if !ok || !isletPart.MatchString(name) {
				continue
			}
			st, err := c.root.Lstat(name)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() || st.Size() != p.Size {
				return fmt.Errorf("%q: invalid part", name)
			}
			if old, ok := c.parts[name]; ok && (old.SHA256 != p.SHA256 || old.Size != p.Size) {
				return fmt.Errorf("%q: conflicting parts", name)
			}
			c.parts[name] = p
			found++
		}
		// An unselected item has no files in a selective mirror.
		if found != 0 && found != len(item.Parts) {
			return fmt.Errorf("%s: incomplete islet", item.ID)
		}
	}
	return nil
}

func (s *catalogSources) size() int64 {
	var total int64
	for _, c := range s.copies {
		for _, p := range c.parts {
			total += p.Size
		}
	}
	return total
}

// A single rename makes all catalogues visible together. Nothing from
// a failed copy is served by keptCatalogs.
func (s *catalogSources) keep(ctx context.Context, data string, progress func(uint32)) error {
	if len(s.copies) == 0 {
		return nil
	}
	if err := s.present(); err != nil {
		return err
	}
	dir := filepath.Join(data, installmedia.OrganizationDataDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, ".catalogs-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	total := s.size()
	var done int64
	last := uint32(partBoot)
	for i, c := range s.copies {
		dst := filepath.Join(tmp, fmt.Sprintf("%02d", i))
		if err := os.Mkdir(dst, 0700); err != nil {
			return err
		}
		for name, p := range c.parts {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := c.copyPart(dst, name, p); err != nil {
				return err
			}
			done += p.Size
			if percent := partBoot + uint32(20*done/total); percent > last {
				progress(percent)
				last = percent
			}
		}
		if err := os.WriteFile(filepath.Join(dst, catalog.File), c.raw, 0600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dst, catalog.SignatureFile), c.sig, 0600); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.present(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, installmedia.OrganizationCatalogsDir))
}

func (c *catalogCopy) copyPart(dir, name string, p catalog.Part) error {
	src, err := c.open(name)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, p.Size+1))
	if err == nil && (n != p.Size || hex.EncodeToString(h.Sum(nil)) != p.SHA256) {
		err = fmt.Errorf("%q: damaged part", name)
	}
	if err == nil {
		err = dst.Sync()
	}
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	return err
}

func catalogStop(err error) error {
	return stopped(installv1.StopKind_STOP_KIND_KEY, "Impossible de copier les îlots", "Vérifiez les fichiers sur la clé USB et laissez-la branchée jusqu’à la fin de l’installation. Puis recommencez.", err)
}
