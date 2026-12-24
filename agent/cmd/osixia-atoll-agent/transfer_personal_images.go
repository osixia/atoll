package main

import (
	"context"
	"errors"
	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"io"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Only dependencies of this destination person's selected islets enter their
// pending package. A different selected person's private image never follows.
func personalImportImages(person policybundle.Person, images []policybundle.Image) ([]policybundle.Image, error) {
	wanted := map[string]bool{}
	for _, key := range person.Islets {
		if print := person.Policy.Islets[key].InitialImage; print != "" {
			wanted[print] = true
		}
	}
	parsed := map[string]isletfile.Manifest{}
	for _, im := range images {
		m, err := isletfile.ParseManifest(im.Manifest)
		if err != nil {
			return nil, err
		}
		parsed[m.Disk.SHA256] = m
	}
	for range len(images) + 1 {
		changed := false
		for print := range wanted {
			if m, ok := parsed[print]; ok && m.From != nil && !wanted[m.From.SHA256] {
				wanted[m.From.SHA256] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	var selected []policybundle.Image
	for _, im := range images {
		m, _ := isletfile.ParseManifest(im.Manifest)
		if wanted[m.Disk.SHA256] {
			selected = append(selected, im)
		}
	}
	return selected, nil
}

func (p *pendingImports) applyPersonalImages(ctx context.Context, id, space string, b *policybundle.Bundle) error {
	if len(b.Archive.Images) == 0 {
		return nil
	}
	roots, err := isletimages.OpenPrivate(space, p.uid)
	if err != nil {
		return err
	}
	defer roots.Close()
	// The catalogs the person brings verify their images too, and those
	// her policy gives.
	var own catalogtrust.File
	if len(b.Archive.People) == 1 && b.Archive.People[0].Catalogs != nil {
		own = *b.Archive.People[0].Catalogs
	}
	dir := filepath.Join(space, "islets", "references", "images")
	revocations := func() []string {
		if p.imageRevoked != nil {
			return p.imageRevoked()
		}
		return nil
	}
	// An image nobody trusted signed carries an islet only once inspected,
	// each under it too (ARCHITECTURE.md 12.5).
	var keys []isletfile.Key
	if p.imageKeys != nil {
		keys = p.imageKeys(id, own)
	}
	trusted, inspect := trustedImage(keys), imageInspector(id, p.callVault)
	checkStored := func(print string) error {
		if err := isletimages.CheckRevocations(dir, isletimages.Images, print, revocations()); err != nil {
			return err
		}
		return isletimages.InspectChain(ctx, dir, isletimages.Images, print, trusted, inspect)
	}
	for _, im := range b.Archive.Images {
		m, err := isletfile.ParseManifest(im.Manifest)
		if err != nil {
			return err
		}
		if isletfile.RevokedID(isletfile.SignerID(im.Signature), revocations()) {
			return isletfile.ErrRevoked
		}
		if p.imageKeys != nil {
			var verified bool
			m, verified, err = isletfile.VerifyManifest(im.Manifest, im.Signature, keys)
			allowed := p.imageUnverified != nil && p.imageUnverified(id)
			if err != nil || !verified && !allowed {
				return errors.New("Une image importée n’est plus vérifiée pour cette personne.")
			}
		}
		target := roots.Images()
		if isletimages.Has(target, m.Disk.SHA256) {
			if err := checkStored(m.Disk.SHA256); err != nil {
				return err
			}
			continue
		}
		// What it stands on: taken back before it, or common (ARCHITECTURE.md
		// 12.9).
		if m.From != nil && !isletimages.Has(target, m.From.SHA256) {
			if err := roots.UseCommon(isletimages.Images, m.From.SHA256); err != nil {
				return errors.New("Un îlot dont part cet îlot n’a pas encore été repris.")
			}
		}
		if m.From != nil {
			if chain, err := isletimages.ParentChain(dir, isletimages.Images, m); err != nil || len(chain) >= isletfile.MaxChain {
				return isletimages.ErrChain
			}
			if err := checkStored(m.From.SHA256); err != nil {
				return err
			}
		}
		input, err := os.OpenFile(filepath.Join(p.dir, id, m.Disk.SHA256+".stream"), os.O_RDONLY, 0)
		if errors.Is(err, os.ErrNotExist) && isletimages.Has(isletimages.Images, m.Disk.SHA256) {
			// Sealed under her activation code, her part does not carry
			// it: it came with the import, common (transfer_activation.go).
			if err := roots.UseCommon(isletimages.Images, m.Disk.SHA256); err != nil {
				return err
			}
			if err := checkStored(m.Disk.SHA256); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		reader, writer := io.Pipe()
		go func() {
			defer input.Close()
			writer.CloseWithError(b.OpenStream(m.Disk.SHA256, m.Disk.Size, contextReader{ctx: ctx, r: input}, writer))
		}()
		before := inspect
		if trusted(im.Manifest, im.Signature) {
			before = nil
		}
		err = isletimages.KeepStreamContext(ctx, target, m, im.Manifest, im.Signature, reader, before)
		reader.Close()
		if err != nil {
			return err
		}
		// Allows the normal exact-image restore path to discover this reference.
		if err := os.WriteFile(filepath.Join(target, m.Disk.SHA256, "portable"), []byte("1\n"), 0444); err != nil {
			return err
		}
	}
	return nil
}
