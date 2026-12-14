package builder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/islets"
)

// The islets an islet being prepared starts from (ARCHITECTURE.md 12.9),
// each in images/<print of its disk>/, read-only, laid out as Atoll keeps
// them: the disk of a layer names its parent by isletfile.LayerParent, so
// that a layer over a layer opens here as there.
const parentsDir = "images"

const (
	parentDisk      = "reference.qcow2"
	parentManifest  = "manifest.json"
	parentSignature = "manifest.sig"
)

// parentPath is the folder of the islet of print kept here.
func (s *Store) parentPath(print string) string {
	return filepath.Join(s.Dir, parentsDir, print)
}

// useParent keeps the islet of src, checked as Atoll checks it, and gives
// it with the path of its disk. One that is itself a layer needs the islet
// it is over kept here first.
func (s *Store) useParent(ctx context.Context, src isletSource) (isletfile.Manifest, string, error) {
	f, err := src.open()
	if err != nil {
		return isletfile.Manifest{}, "", fmt.Errorf("Ce fichier n’est pas lisible : %s", src)
	}
	defer f.Close()
	file, err := isletfile.Open(f, nil)
	if err != nil {
		return isletfile.Manifest{}, "", fmt.Errorf("Ce fichier d’îlot n’est pas valable : %w", err)
	}
	m := file.Manifest
	dir := s.parentPath(m.Disk.SHA256)
	disk := filepath.Join(dir, parentDisk)
	if _, err := os.Stat(disk); err == nil {
		return m, disk, nil
	}
	inspect := islets.Inspect
	if m.From != nil {
		if _, err := os.Stat(filepath.Join(s.parentPath(m.From.SHA256), parentDisk)); err != nil {
			return isletfile.Manifest{}, "", fmt.Errorf("« %s » part de « %s » (version %s) : ajoutez d’abord son fichier.", m.Name, m.From.Name, m.From.Version)
		}
		if chain, err := s.parentChain(m.From.SHA256); err != nil || len(chain) >= isletfile.MaxChain {
			return isletfile.Manifest{}, "", errors.New("Cet îlot part d’îlots trop nombreux ou incomplets.")
		}
		from := m.From.SHA256
		inspect = func(ctx context.Context, path string, capacity int64) error {
			return islets.InspectLayer(ctx, path, capacity, from)
		}
	}
	if err := os.MkdirAll(filepath.Join(s.Dir, parentsDir), 0o700); err != nil {
		return isletfile.Manifest{}, "", err
	}
	partial, err := os.MkdirTemp(filepath.Join(s.Dir, parentsDir), ".parent-")
	if err != nil {
		return isletfile.Manifest{}, "", err
	}
	defer os.RemoveAll(partial)
	to, err := os.OpenFile(filepath.Join(partial, parentDisk), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return isletfile.Manifest{}, "", err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(to, sum), readerContext{ctx: ctx, r: file.Disk()})
	if err == nil {
		err = file.Finish()
	}
	if e := to.Close(); err == nil {
		err = e
	}
	if err != nil {
		return isletfile.Manifest{}, "", fmt.Errorf("L’îlot de départ n’a pas pu être copié : %w", err)
	}
	if n != m.Disk.Size || hex.EncodeToString(sum.Sum(nil)) != m.Disk.SHA256 {
		return isletfile.Manifest{}, "", errors.New("L’îlot de départ est abîmé : son empreinte ne correspond pas.")
	}
	if err := inspect(ctx, filepath.Join(partial, parentDisk), m.Disk.Capacity); err != nil {
		return isletfile.Manifest{}, "", fmt.Errorf("Le disque de l’îlot de départ n’a pas la forme attendue : %w", err)
	}
	if err := os.Chmod(filepath.Join(partial, parentDisk), 0o400); err != nil {
		return isletfile.Manifest{}, "", err
	}
	// Its manifest and its signature as they came: the file is written again
	// the same, for Atoll to keep it before a layer over it.
	if err := os.WriteFile(filepath.Join(partial, parentManifest), file.Raw, 0o400); err != nil {
		return isletfile.Manifest{}, "", err
	}
	if file.Signature != nil {
		if err := os.WriteFile(filepath.Join(partial, parentSignature), file.Signature, 0o400); err != nil {
			return isletfile.Manifest{}, "", err
		}
	}
	if err := os.Chmod(partial, 0o500); err != nil {
		return isletfile.Manifest{}, "", err
	}
	if err := os.Rename(partial, dir); err != nil {
		return isletfile.Manifest{}, "", err
	}
	return m, disk, nil
}

// parentChain gives the prints of the islets under the islet of print kept
// here, its parent first, each kept here, read from their manifests.
func (s *Store) parentChain(print string) ([]string, error) {
	var chain []string
	seen := map[string]bool{print: true}
	for {
		raw, err := os.ReadFile(filepath.Join(s.parentPath(print), parentManifest))
		if err != nil {
			return nil, err
		}
		m, err := isletfile.ParseManifest(raw)
		if err != nil || m.Disk.SHA256 != print {
			return nil, errors.New("manifest of another islet")
		}
		if m.From == nil {
			return chain, nil
		}
		print = m.From.SHA256
		if seen[print] || len(chain) == isletfile.MaxChain {
			return nil, errors.New("too many islets under")
		}
		seen[print] = true
		chain = append(chain, print)
	}
}

// ParentPrints gives the islets p is over, the lowest first: for Atoll to
// keep them before p (ARCHITECTURE.md 12.9), each file written again by
// WriteParent.
func (s *Store) ParentPrints(p Project) ([]string, error) {
	if p.Parent == nil {
		return nil, nil
	}
	chain, err := s.parentChain(p.Parent.SHA256)
	if err != nil {
		return nil, fmt.Errorf("L’îlot de départ n’a plus son fichier : %w", err)
	}
	all := append([]string{p.Parent.SHA256}, chain...)
	ordered := make([]string, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- {
		ordered = append(ordered, all[i])
	}
	return ordered, nil
}

// WriteParent writes again the file of the islet of print kept here to out,
// the same as it came.
func (s *Store) WriteParent(print, out string) error {
	dir := s.parentPath(print)
	raw, err := os.ReadFile(filepath.Join(dir, parentManifest))
	if err != nil {
		return fmt.Errorf("L’îlot de départ n’a plus son fichier : %w", err)
	}
	signature, err := os.ReadFile(filepath.Join(dir, parentSignature))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	disk, err := os.Open(filepath.Join(dir, parentDisk))
	if err != nil {
		return err
	}
	defer disk.Close()
	info, err := disk.Stat()
	if err != nil {
		return err
	}
	to, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer to.Close()
	if err := isletfile.Write(to, raw, signature, disk, info.Size()); err != nil {
		return err
	}
	return to.Sync()
}

// useParentsBeside keeps the islets the islet of src stands on, the lowest
// first, each found by the print of its disk among the files of dir, else
// among the images kept on this computer (kept): what a build starts from
// when it is itself a layer.
func (s *Store) useParentsBeside(ctx context.Context, src isletSource, dir string, kept []string) error {
	m, err := fileManifest(src)
	if err != nil {
		return err
	}
	var found []isletSource
	for m.From != nil {
		if len(found) == isletfile.MaxChain {
			return errors.New("Cet îlot part d’îlots trop nombreux.")
		}
		if _, err := os.Stat(filepath.Join(s.parentPath(m.From.SHA256), parentDisk)); err == nil {
			break
		}
		under, err := sourceOfDisk(dir, kept, m.From.SHA256)
		if err != nil {
			return fmt.Errorf("« %s » part de « %s » (version %s), absent de %s.", m.Name, m.From.Name, m.From.Version, dir)
		}
		found = append(found, under)
		if m, err = fileManifest(under); err != nil {
			return err
		}
	}
	for i := len(found) - 1; i >= 0; i-- {
		if _, _, err := s.useParent(ctx, found[i]); err != nil {
			return err
		}
	}
	return nil
}

// fileManifest reads the manifest of the islet of src, without its disk.
func fileManifest(src isletSource) (isletfile.Manifest, error) {
	f, err := src.open()
	if err != nil {
		return isletfile.Manifest{}, err
	}
	defer f.Close()
	file, err := isletfile.Open(f, nil)
	if err != nil {
		return isletfile.Manifest{}, fmt.Errorf("%s : fichier refusé : %w", filepath.Base(src.path), err)
	}
	return file.Manifest, nil
}

// sourceOfDisk finds the islet whose disk has print: among the islet files
// of dir, whole or in parts, else among the images kept in the folders of
// kept, under that print. Each is checked again where it is used.
func sourceOfDisk(dir string, kept []string, print string) (isletSource, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*"+isletfile.Extension))
	if err != nil {
		return isletSource{}, err
	}
	split, err := filepath.Glob(filepath.Join(dir, "*"+isletfile.Extension+".0"))
	if err != nil {
		return isletSource{}, err
	}
	for _, p := range split {
		if p = strings.TrimSuffix(p, ".0"); !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	for _, path := range paths {
		if m, err := fileManifest(isletSource{path: path}); err == nil && m.Disk.SHA256 == print {
			return isletSource{path: path}, nil
		}
	}
	if !validPrint.MatchString(print) {
		return isletSource{}, os.ErrNotExist
	}
	for _, root := range kept {
		src := isletSource{path: filepath.Join(root, print), kept: true}
		if info, err := os.Lstat(src.path); err != nil || !info.IsDir() {
			continue
		}
		if m, err := fileManifest(src); err == nil && m.Disk.SHA256 == print {
			return src, nil
		}
	}
	return isletSource{}, os.ErrNotExist
}
