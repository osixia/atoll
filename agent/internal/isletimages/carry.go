package isletimages

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/contracts/isletfile"
)

// Carry preserves root ownership when a person creates or removes their vault.
// The session copies its mutable files separately, never these references.
func Carry(ctx context.Context, from, to string, owner int, common string) error {
	source := filepath.Join(from, "islets", "references")
	if _, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	roots, err := OpenPrivate(to, owner)
	if err != nil {
		return err
	}
	defer roots.Close()
	{
		dir := filepath.Join(source, "images")
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(entries) > 4096 {
			return errors.New("too many personal references")
		}
		for _, entry := range entries {
			if !validPrint.MatchString(entry.Name()) {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				target, err := os.Readlink(filepath.Join(dir, entry.Name()))
				if err != nil {
					return err
				}
				if target != filepath.Join(common, entry.Name()) {
					return ErrDisk
				}
				if err := roots.UseCommon(common, entry.Name()); err != nil {
					return err
				}
				continue
			}
			manifest, err := ReadMetadata(dir, entry.Name(), manifestFile, 64<<10)
			if err != nil {
				return err
			}
			signature, err := ReadMetadata(dir, entry.Name(), signatureFile, 4096)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			m, err := isletfile.ParseManifest(manifest)
			if err != nil || m.Disk.SHA256 != entry.Name() {
				return ErrDisk
			}
			destination := roots.Images()
			input, err := OpenReference(dir, entry.Name())
			if err != nil {
				return err
			}
			err = KeepStreamContext(ctx, destination, m, manifest, signature, input)
			input.Close()
			if err != nil {
				return err
			}
			// Keep provenance and offline discovery metadata, without making it mutable.
			for _, name := range []string{"catalog.json", "catalog.sig", "portable"} {
				data, e := ReadMetadata(dir, entry.Name(), name, 1<<20)
				if errors.Is(e, os.ErrNotExist) {
					continue
				}
				if e != nil {
					return e
				}
				path := filepath.Join(destination, entry.Name(), name)
				if _, e := os.Lstat(path); e == nil {
					continue
				}
				if err := writeReadOnly(path, data); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func IsPrivateReferencePath(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && (rel == filepath.Join("islets", "references") || strings.HasPrefix(rel, filepath.Join("islets", "references")+string(filepath.Separator)))
}
