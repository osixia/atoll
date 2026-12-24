package islets

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"

	"github.com/osixia/atoll/contracts/isletfile"
)

// The images of the islets (ARCHITECTURE.md 12.11): the reference disk of an
// islet, kept once under its print and shared, read only, by its instances,
// each with its own disk over it; with it, the manifest and the signature
// of its file, by which osixia-atoll-agent verifies each instance again. An image
// goes once no instance uses it.

const (
	imagesDir      = "images"
	imageDir       = "image"
	imageManifest  = "manifest.json"
	imageSignature = "manifest.sig"
)

// ErrNoImage refuses an instance more of an islet added before the images,
// whose reference is its own.
var ErrNoImage = errors.New("Cet îlot a été ajouté avant que l’on puisse en avoir plusieurs : ajoutez-le de nouveau pour en faire d’autres.")

// imagePath is where the image of print is: one the person froze, in their
// space, else one common to the people.
func (s *Store) imagePath(print string) string {
	if own := s.ownImagePath(print); exists(own) {
		return own
	}
	private := filepath.Join(s.Dir, "references", "images", print)
	if exists(private) {
		return private
	}
	return filepath.Join(s.ImagesDir, print)
}

// ownImagePath is where an image the person froze is kept: it holds what
// they did in their islet, so never with the images common to the people.
func (s *Store) ownImagePath(print string) string {
	return filepath.Join(s.Dir, imagesDir, print)
}

func (s *Store) hasImage(print string) bool {
	return validPrint.MatchString(print) && exists(filepath.Join(s.imagePath(print), referenceFile))
}

// NewInstance makes one islet more of the image of the islet id, without
// copying anything: osixia-atoll-agent verifies its manifest again and gives its
// identifier; it has its own disk, empty, its own VM and a name of its own,
// that of its image.
func (s *Store) NewInstance(ctx context.Context, id string) (Record, error) {
	if !s.importing.TryLock() {
		return Record{}, ErrBusy
	}
	defer s.importing.Unlock()
	s.mu.Lock()
	i := slices.IndexFunc(s.records, func(r Record) bool { return r.ID == id })
	var from Record
	if i >= 0 {
		from = s.records[i]
	}
	s.mu.Unlock()
	switch {
	case i < 0:
		return Record{}, ErrUnknown
	case !s.hasImage(from.Image):
		return Record{}, ErrNoImage
	}
	prepared := filepath.Join(s.Dir, preparation)
	if err := os.RemoveAll(prepared); err != nil {
		return Record{}, err
	}
	defer os.RemoveAll(prepared)
	return s.instanceOf(ctx, from, As{TagOf: from.ID}, prepared)
}

// instanceOf makes an islet over the image of from, its other settings
// those of from, for the instance as, named as it says or after its image,
// in prepared, which it creates: the
// manifest kept with the image verified again, by this computer and by
// osixia-atoll-agent, which gives its identifier. The caller holds s.importing.
func (s *Store) instanceOf(ctx context.Context, from Record, as As, prepared string) (Record, error) {
	dir := s.imagePath(from.Image)
	manifest, err := readImageMetadata(dir, imageManifest, isletfile.MaxManifest)
	if err != nil {
		return Record{}, err
	}
	signature, err := readImageMetadata(dir, imageSignature, 4096)
	if errors.Is(err, os.ErrNotExist) {
		signature = nil
	} else if err != nil {
		return Record{}, err
	}
	m, verified, err := isletfile.VerifyManifest(manifest, signature, s.keys())
	if err != nil {
		log.Printf("islets: image of %s: %v", from.ID, err)
		return Record{}, ErrRefused
	}
	if err := s.checkRevocations(m, signature); err != nil {
		return Record{}, err
	}
	if !verified && (from.Verified || s.Unverified == nil || !s.Unverified()) {
		log.Printf("islets: image %s of %s unverified: %d keys, signature of %d bytes, in %s", from.Image, from.ID, len(s.keys()), len(signature), dir)
		return Record{}, ErrUnverified
	}
	if err := os.MkdirAll(prepared, 0o700); err != nil {
		return Record{}, err
	}
	next, err := s.reserveFor(ctx, manifest, signature, as)
	if err != nil {
		return Record{}, err
	}
	kept := false
	defer func() {
		if !kept {
			s.release(context.WithoutCancel(ctx), next)
		}
	}()
	name := from.ImageName
	if name == "" {
		name = m.Name
		if s.CleanName != nil {
			name = s.CleanName(name)
		}
	}
	shown := name
	if as.Name != "" {
		shown = as.Name
	}
	r := from
	r.ID, r.Name, r.ImageName, r.Instance = next, s.uniqueName(shown), name, as.Instance
	if err := s.makeInstance(ctx, r, m.Disk.Capacity, prepared); err != nil {
		return Record{}, err
	}
	kept = true
	return r, nil
}

// pruneImages removes the images no islet uses any more, by what the record
// of each islet on the disk says: one that cannot be read keeps every image,
// rather than lose the disk an islet stands on.
func (s *Store) pruneImages() {
	used := map[string]bool{}
	for _, id := range s.ids() {
		r, err := readRecord(filepath.Join(s.Dir, id, recordFile), id)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			log.Printf("islets: images kept, the record of %s unreadable: %v", id, err)
			return
		}
		// An image frozen keeps the one under it; the former version a
		// renewal kept, its own.
		images := []string{r.Image}
		if previous, err := readRecord(filepath.Join(s.Dir, id, previousRecordFile), id); err == nil {
			images = append(images, previous.Image)
		}
		for _, top := range images {
			for image := top; image != "" && !used[image]; image = s.parentOf(image) {
				used[image] = true
			}
		}
	}
	entries, err := os.ReadDir(filepath.Join(s.Dir, imagesDir))
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || used[e.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(s.Dir, imagesDir, e.Name())); err != nil {
			log.Printf("islets: image %s: %v", e.Name(), err)
		} else {
			log.Printf("islets: image %s removed, no islet uses it", e.Name())
		}
	}
}

// InstanceOfImage makes the instance as of the signed image of publisher
// and islet already here, without downloading anything, as NewInstance
// does: from an islet verified of it, not from a frozen image, which only
// descends from it. ErrNoImage without one.
func (s *Store) InstanceOfImage(ctx context.Context, publisher, islet string, as As) (Record, error) {
	return s.instanceOfSigned(ctx, publisher, islet, "", as)
}

// InstanceOfRelease is InstanceOfImage for the version version of the
// islet, following tag: one more islet of a catalog, the same as if it was
// downloaded.
func (s *Store) InstanceOfRelease(ctx context.Context, publisher, islet, version, tag string, architecture ...string) (Record, error) {
	return s.instanceOfSigned(ctx, publisher, islet, version, As{Tag: tag}, architecture...)
}

// HasRelease tells whether the signed image of version of islet is here,
// one more islet of it made without downloading anything.
func (s *Store) HasRelease(publisher, islet, version string, architecture ...string) bool {
	_, ok := s.signedImage(publisher, islet, version, architecture...)
	return ok
}

// ReleaseLimits are the limits to tell of the image HasRelease finds, those
// of its verified manifest, whatever a catalog says of them.
func (s *Store) ReleaseLimits(publisher, islet, version string, architecture ...string) isletfile.Limits {
	r, _ := s.signedImage(publisher, islet, version, architecture...)
	return isletfile.Wishes{Backups: r.Backups, Ephemeral: r.Ephemeral, Limits: r.Limits}.Told()
}

// signedImage is an islet verified over the signed image of islet of
// publisher, of version unless empty; never a frozen image.
func (s *Store) signedImage(publisher, islet, version string, architecture ...string) (Record, bool) {
	arch := "amd64"
	if len(architecture) > 0 {
		arch = architecture[0]
	}
	records := s.List()
	for _, r := range records {
		if r.Arch() == arch && r.Verified && r.Publisher == publisher && r.PublisherIslet == islet && (version == "" || r.Version == version) &&
			s.hasImage(r.Image) && s.parentOf(r.Image) == "" {
			return r, true
		}
	}
	// An image kept under a layer of this person, without being added
	// (ARCHITECTURE.md 12.9): the very image a catalog would download, by its
	// manifest verified against current keys and its print.
	for _, r := range records {
		if !validPrint.MatchString(r.Parent) {
			continue
		}
		chain, err := s.chain(r.Parent)
		if err != nil {
			continue
		}
		for _, print := range append([]string{r.Parent}, chain...) {
			if s.parentOf(print) != "" {
				continue
			}
			if found, ok := s.signedAt(s.imagePath(print), print, publisher, islet, version); ok && found.Arch() == arch {
				return found, true
			}
		}
	}
	// An image kept without an islet of this person over it: preloaded by
	// the import of a workstation, or kept for another person, or after the
	// islets over it were removed (ARCHITECTURE.md 12.9). Its manifest
	// verified against current keys, never downloaded again.
	for _, root := range []string{filepath.Join(s.Dir, "references", "images"), s.ImagesDir} {
		entries, err := os.ReadDir(root)
		if err == nil && len(entries) <= 4096 {
			for _, e := range entries {
				if !e.IsDir() || !validPrint.MatchString(e.Name()) {
					continue
				}
				dir := filepath.Join(root, e.Name())
				if found, ok := s.signedAt(dir, e.Name(), publisher, islet, version); ok && found.Arch() == arch {
					return found, true
				}
			}
		}
	}
	return Record{}, false
}

// signedAt is the image of print kept in dir as the record to make an
// instance of, when its manifest, signed by a key trusted now, is that of
// islet of publisher, of version unless empty, and of this very disk.
func (s *Store) signedAt(dir, print, publisher, islet, version string) (Record, bool) {
	if !exists(filepath.Join(dir, referenceFile)) {
		return Record{}, false
	}
	manifest, err := readImageMetadata(dir, imageManifest, isletfile.MaxManifest)
	if err != nil {
		return Record{}, false
	}
	signature, err := readImageMetadata(dir, imageSignature, 4096)
	if err != nil {
		return Record{}, false
	}
	m, verified, err := isletfile.VerifyManifest(manifest, signature, s.keys())
	if err != nil || !verified || m.Publisher.ID != publisher || m.Publisher.Islet != islet || version != "" && m.Version != version || m.Disk.SHA256 != print {
		return Record{}, false
	}
	r := record("", m, true, m.Name)
	r.KeyID = isletfile.SignerID(signature)
	r.Image = print
	r.ImageName = m.Name
	if m.From != nil {
		r.Parent = m.From.SHA256
	}
	return r, true
}

func (s *Store) instanceOfSigned(ctx context.Context, publisher, islet, version string, as As, architecture ...string) (Record, error) {
	from, found := s.signedImage(publisher, islet, version, architecture...)
	if !found {
		return Record{}, ErrNoImage
	}
	if !s.importing.TryLock() {
		return Record{}, ErrBusy
	}
	defer s.importing.Unlock()
	prepared := filepath.Join(s.Dir, preparation)
	if err := os.RemoveAll(prepared); err != nil {
		return Record{}, err
	}
	defer os.RemoveAll(prepared)
	return s.instanceOf(ctx, from, as, prepared)
}

// InstanceOfHash restores the exact signed image selected in a portable
// export. A different version from a catalog is never substituted silently.
func (s *Store) InstanceOfHash(ctx context.Context, hash, publisher, name string, as As) (Record, error) {
	if !validPrint.MatchString(hash) {
		return Record{}, ErrNoImage
	}
	dir := s.imagePath(hash)
	raw, err := readImageMetadata(dir, imageManifest, isletfile.MaxManifest)
	if err != nil {
		return Record{}, ErrNoImage
	}
	signature, err := readImageMetadata(dir, imageSignature, 4096)
	if err != nil && !(publisher == "" && name == "" && errors.Is(err, os.ErrNotExist)) {
		return Record{}, ErrUnverified
	}
	m, verified, err := isletfile.VerifyManifest(raw, signature, s.keys())
	if err := s.checkRevocations(m, signature); err != nil {
		return Record{}, err
	}
	signed := verified && m.Publisher.ID == publisher && m.Publisher.Islet == name
	unverified := !verified && publisher == "" && name == "" && s.Unverified != nil && s.Unverified()
	if err != nil || !signed && !unverified || m.Disk.SHA256 != hash {
		return Record{}, ErrRefused
	}
	if !s.importing.TryLock() {
		return Record{}, ErrBusy
	}
	defer s.importing.Unlock()
	if err := s.inspectChain(ctx, m, signature); err != nil {
		return Record{}, err
	}
	from := record("", m, verified, m.Name)
	from.KeyID = isletfile.SignerID(signature)
	from.Image = hash
	from.ImageName = m.Name
	if m.From != nil {
		from.Parent = m.From.SHA256
	}
	prepared := filepath.Join(s.Dir, preparation)
	if err := os.RemoveAll(prepared); err != nil {
		return Record{}, err
	}
	defer os.RemoveAll(prepared)
	return s.instanceOf(ctx, from, as, prepared)
}

// inspectChain inspects the disk of the image kept here of manifest m, and
// of each under it, that no trusted publisher signed (ARCHITECTURE.md 12.5):
// QEMU opens them all, and what one names is not seen from the one above.
func (s *Store) inspectChain(ctx context.Context, m isletfile.Manifest, signature []byte) error {
	if m.From != nil && !s.HasParent(*m.From) {
		return ErrNoParent{Parent: *m.From}
	}
	for depth := 0; ; depth++ {
		if depth > isletfile.MaxChain {
			return ErrRefused
		}
		raw, err := readImageMetadata(s.imagePath(m.Disk.SHA256), imageManifest, isletfile.MaxManifest)
		if err != nil {
			return ErrRefused
		}
		if _, verified, err := isletfile.VerifyManifest(raw, signature, s.keys()); err != nil || !verified {
			if err := s.inspectDisk(ctx, s.ParentPath(m.Disk.SHA256), m); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				log.Printf("islets: inspection of image %s: %v", m.Disk.SHA256, err)
				return ErrRefused
			}
		}
		if m.From == nil {
			return nil
		}
		print := m.From.SHA256
		parent, ok := s.manifestOf(print)
		if !ok {
			return ErrNoParent{Parent: *m.From}
		}
		if signature, err = readImageMetadata(s.imagePath(print), imageSignature, 4096); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ErrRefused
		}
		m = parent
	}
}

// inspectDisk inspects the disk at path of an image of manifest m.
func (s *Store) inspectDisk(ctx context.Context, path string, m isletfile.Manifest) error {
	if m.From != nil {
		layer := s.inspectLayer
		if layer == nil {
			layer = InspectLayer
		}
		return layer(ctx, path, m.Disk.Capacity, m.From.SHA256)
	}
	inspect := s.inspect
	if inspect == nil {
		inspect = Inspect
	}
	return inspect(ctx, path, m.Disk.Capacity)
}
