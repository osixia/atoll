package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/policybundle"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

func (t *policyTransfer) addBaseIslets(a *policybundle.Archive, person *policybundle.Person, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if t.islets == nil {
		return errors.New("Les îlots ne sont pas disponibles.")
	}
	p := person.Policy
	// A map returned by the policy store must never be mutated in place.
	raw, err := jsonPolicy(p)
	if err != nil {
		return err
	}
	p, err = policy.Parse(raw)
	if err != nil {
		return err
	}
	original := p
	p.Islets = map[string]policy.Islet{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			return errors.New("Un îlot est sélectionné plusieurs fois.")
		}
		seen[id] = true
		var entry *envlist.Entry
		for _, e := range t.islets.trusted.Entries() {
			if e.ID == id && e.Person == person.Key {
				copy := e
				entry = &copy
				break
			}
		}
		if entry == nil {
			return errors.New("Cet îlot ne dispose pas d’une image de base vérifiée.")
		}
		if err := t.appendImage(a, entry.Image, entry.Publisher == "", person.Key); err != nil {
			return err
		}
		key := entry.Instance
		if key == "" {
			for i := len(person.Islets) + 1; ; i++ {
				candidate := "export-" + strconv.Itoa(i)
				_, used := original.Islets[candidate]
				_, taken := p.Islets[candidate]
				if !used && !taken {
					key = candidate
					break
				}
			}
		}
		n := policy.NamedIslet(id, entry.Instance, entry.Publisher, entry.PublisherIslet, true)
		if entry.Publisher != "" {
			n.Image = entry.Publisher + "/" + entry.PublisherIslet
		}
		rule := original.IsletOf(n)
		rule.Image = n.Image
		if rule.Image == "" {
			rule.Name, rule.Installed = nil, nil
		}
		rule.InitialImage, rule.InitialTag = entry.Image, ""
		// The tag the person chose goes with the islet (ARCHITECTURE.md
		// 12.9, « Étiquettes »): latest is none.
		if entry.Publisher != "" {
			rule.InitialTag = entry.Tag
		}
		p.Islets[key] = rule
		person.Islets = append(person.Islets, key)
		if person.SourceIslets == nil {
			person.SourceIslets = map[string]string{}
		}
		person.SourceIslets[key] = id
	}
	person.Policy = p
	return nil
}
func jsonPolicy(p policy.Policy) ([]byte, error) { return json.Marshal(p) }

func matchesTransferManifest(dir, hash string, manifest, signature []byte) bool {
	if dir == "" || !policy.ValidFilePrint(hash) {
		return false
	}
	dir = filepath.Join(dir, hash)
	raw, err := readSmall(filepath.Join(dir, "manifest.json"), 64<<10)
	if err != nil || !bytes.Equal(raw, manifest) {
		return false
	}
	sig, err := readSmall(filepath.Join(dir, "manifest.sig"), 4096)
	return (err == nil || len(signature) == 0 && errors.Is(err, os.ErrNotExist)) && bytes.Equal(sig, signature)
}

// appendImage adds the image of print to a, after those it stands on
// (ARCHITECTURE.md 12.9): unverified tells an islet without publisher, whose
// image must have no signature that holds; one under it may have either.
func (t *policyTransfer) appendImage(a *policybundle.Archive, print string, unverified bool, person string) error {
	return t.appendChain(a, print, &unverified, person, 0)
}

func (t *policyTransfer) appendChain(a *policybundle.Archive, print string, unverified *bool, person string, depth int) error {
	for _, im := range a.Images {
		m, _, _ := isletfile.VerifyManifest(im.Manifest, im.Signature, nil)
		if m.Disk.SHA256 == print {
			return nil
		}
	}
	if !policy.ValidFilePrint(print) {
		return errors.New("L’image de cet îlot manque.")
	}
	if depth > isletfile.MaxChain {
		return isletimages.ErrChain
	}
	dir := t.imageDirectory(person, print)
	manifest, err := isletimages.ReadMetadata(dir, print, "manifest.json", 64<<10)
	if err != nil {
		return err
	}
	signature, err := isletimages.ReadMetadata(dir, print, "manifest.sig", 4096)
	if err != nil && !((unverified == nil || *unverified) && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	m, verified, err := isletfile.VerifyManifest(manifest, signature, t.islets.keys())
	if err != nil || m.Disk.SHA256 != print || unverified != nil && *unverified == verified {
		return errors.New("L’image de cet îlot n’est plus vérifiée.")
	}
	if m.From != nil {
		if err := t.appendChain(a, m.From.SHA256, nil, person, depth+1); err != nil {
			return err
		}
	}
	a.Images = append(a.Images, policybundle.Image{Manifest: manifest, Signature: signature})
	return nil
}
func (t *policyTransfer) imageStreams(ctx context.Context, a policybundle.Archive, b *policybundle.Bundle) ([]namedFile, error) {
	var out []namedFile
	for _, im := range a.Images {
		m, _, err := isletfile.VerifyManifest(im.Manifest, im.Signature, nil)
		if err != nil {
			return nil, err
		}
		dir := t.islets.images
		for _, person := range a.People {
			candidate := t.imageDirectory(person.Key, m.Disk.SHA256)
			if isletimages.Has(candidate, m.Disk.SHA256) {
				dir = candidate
				break
			}
		}
		sourceDir, sourcePrint := dir, m.Disk.SHA256
		chunks := (m.Disk.Size+policybundle.ChunkSize-1)/policybundle.ChunkSize + 1
		overhead := int64(5)
		if b.Protected {
			overhead += 28
		}
		out = append(out, namedFile{name: m.Disk.SHA256 + ".stream", size: m.Disk.Size + chunks*overhead, open: func() (io.ReadCloser, error) {
			f, err := isletimages.OpenReference(sourceDir, sourcePrint)
			if err != nil {
				return nil, err
			}
			r, w := io.Pipe()
			go func() {
				err := b.SealStream(m.Disk.SHA256, m.Disk.Size, contextReader{ctx: ctx, r: f}, w)
				f.Close()
				w.CloseWithError(err)
			}()
			return r, nil
		}})
	}
	return out, nil
}

// USB input is bounded at every read. EOF is checked by OpenStream after its
// authenticated final marker; metadata from the USB VM is never trusted.
type keyReader struct {
	usb       keyFiles
	bus, file string
	offset    uint64
	remaining int64
}

func (r *keyReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	want := min(len(p), readPart, int(r.remaining))
	data, err := r.usb.ReadPart(r.bus, r.file, r.offset, uint32(want))
	if err != nil {
		return 0, err
	}
	if len(data) > want {
		return 0, errors.New("Réponse de la clé trop grande.")
	}
	n := copy(p, data)
	r.offset += uint64(n)
	r.remaining -= int64(n)
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}
func (t *policyTransfer) receiveImages(ctx context.Context, usb keyFiles, bus, dir string, b *policybundle.Bundle, approved ...[]isletfile.Key) error {
	keys := []isletfile.Key{}
	if t.islets != nil && t.islets.keys != nil {
		keys = t.islets.keys()
	}
	if len(approved) > 0 {
		keys = approved[0]
	}
	if len(b.Archive.Images) == 0 {
		return nil
	}
	if t.islets == nil {
		return errors.New("Les îlots ne sont pas disponibles.")
	}
	// Validate the complete dependency set before copying or publishing images.
	known := map[string]isletfile.Manifest{}
	depth := map[string]int{}
	var needed uint64
	revoked := t.store.Organization().RevokedKeys
	if b.Archive.Organization != nil {
		revoked = slices.Concat(revoked, b.Archive.Organization.RevokedKeys)
	}
	for _, im := range b.Archive.Images {
		m, verified, err := isletfile.VerifyManifest(im.Manifest, im.Signature, keys)
		// Each image, under a layer too, admitted as if added alone
		// (ARCHITECTURE.md 12.9).
		unverified := t.islets.verifiedOnly == nil || !t.islets.verifiedOnly()
		if err != nil || isletfile.RevokedID(isletfile.SignerID(im.Signature), revoked) || !verified && !unverified || m.Architecture != runtime.GOARCH {
			return errors.New("Un îlot de cet export n’est pas vérifié sur cet ordinateur.")
		}
		if m.From != nil {
			parent := m.From.SHA256
			under, inExport := depth[parent]
			if !inExport {
				chain, err := isletimages.Chain(t.islets.images, t.islets.images, parent)
				if err != nil {
					return errors.New("Un îlot dont part un îlot de cet export manque.")
				}
				under = len(chain)
			}
			if under+1 > isletfile.MaxChain {
				return isletimages.ErrChain
			}
			depth[m.Disk.SHA256] = under + 1
		} else {
			depth[m.Disk.SHA256] = 0
		}
		known[m.Disk.SHA256] = m
		target := t.islets.images
		if isletimages.Has(target, m.Disk.SHA256) {
			if !verified && !matchesTransferManifest(target, m.Disk.SHA256, im.Manifest, im.Signature) {
				return errors.New("Une image de cet export existe déjà avec un manifeste ou une signature différente.")
			}
		} else {
			needed += uint64(m.Disk.Size)
		}
	}
	for _, person := range b.Archive.People {
		for _, key := range person.Islets {
			rule := person.Policy.Islets[key]
			image, selected := known[rule.InitialImage]
			if !selected {
				continue
			}
			if rule.Image == "" && image.Publisher == nil {
				continue
			}
			publisher, name, _ := strings.Cut(rule.Image, "/")
			if image.Publisher == nil || image.Publisher.ID != publisher || image.Publisher.Islet != name {
				return errors.New("L’image d’un îlot ne correspond pas à celle annoncée dans cet export.")
			}
		}
	}
	_ = needed
	_ = ctx
	_ = usb
	_ = dir
	return nil
}

func hasIslet(p policybundle.Person, key string) bool { return slices.Contains(p.Islets, key) }

// selectedImages keeps only the signed ancestors needed by the requested
// islets. A deselected person's images are neither read from USB nor cached.
func selectedImages(a policybundle.Archive, s *agentv1.TransferSelection) ([]policybundle.Image, error) {
	manifests := map[string]isletfile.Manifest{}
	for _, image := range a.Images {
		m, _, err := isletfile.VerifyManifest(image.Manifest, image.Signature, nil)
		if err != nil {
			return nil, err
		}
		manifests[m.Disk.SHA256] = m
	}
	needed := map[string]bool{}
	var add func(string) error
	add = func(hash string) error {
		if needed[hash] {
			return nil
		}
		m, ok := manifests[hash]
		if !ok {
			return errors.New("L’image d’un îlot manque dans cet export.")
		}
		needed[hash] = true
		if m.From != nil {
			return add(m.From.SHA256)
		}
		return nil
	}
	seen := map[string]bool{}
	for _, choice := range s.People {
		if choice == nil || seen[choice.Key] {
			return nil, errPersonUnknown
		}
		seen[choice.Key] = true
		found := false
		for _, person := range a.People {
			if person.Key != choice.Key {
				continue
			}
			found = true
			for _, key := range choice.Islets {
				if !slices.Contains(person.Islets, key) {
					return nil, errors.New("Îlot inconnu dans cet export.")
				}
				if err := add(person.Policy.Islets[key].InitialImage); err != nil {
					return nil, err
				}
			}
		}
		if !found {
			return nil, errPersonUnknown
		}
	}
	var images []policybundle.Image
	for _, image := range a.Images {
		m, _, _ := isletfile.VerifyManifest(image.Manifest, image.Signature, nil)
		if needed[m.Disk.SHA256] {
			images = append(images, image)
		}
	}
	return images, nil
}

// importedCatalogs are the catalogs of person the import gives them, as
// chosen: none, the preinstalled ones alone, unless their catalogs are
// (ARCHITECTURE.md 8.6).
func importedCatalogs(person policybundle.Person, choice *agentv1.TransferPerson) catalogtrust.File {
	if choice.Catalogs && person.Catalogs != nil {
		return *person.Catalogs
	}
	return catalogtrust.File{}
}

// A selected person's catalog trust applies to their new identity only. The
// destination organisation remains authoritative, including its revocations.
func (t *policyTransfer) importImageKeys(a policybundle.Archive, s *agentv1.TransferSelection) ([]isletfile.Key, error) {
	organization := t.store.Organization()
	if s.Organization {
		if a.Organization == nil {
			return nil, errors.New("Cet export ne contient pas d’organisation.")
		}
		if !reflect.DeepEqual(organization, policy.Organization{}) && !reflect.DeepEqual(organization, *a.Organization) {
			return nil, errors.New("Cet ordinateur appartient déjà à une organisation.")
		}
		organization = *a.Organization
	}
	var keys []isletfile.Key
	if t.islets != nil && t.islets.keys != nil {
		keys = append(keys, t.islets.keys()...)
	}
	for _, choice := range s.People {
		if choice == nil {
			return nil, errPersonUnknown
		}
		for _, person := range a.People {
			if person.Key == choice.Key {
				var given []catalogtrust.Catalog
				if choice.Policy {
					// The private catalogs its policy gives, their tokens
					// taken or the catalogs left out (exportArchive).
					given = givenCatalogs(person.Policy)
				}
				keys = append(keys, trustedKeys(importedCatalogs(person, choice), organization, given)...)
			}
		}
	}
	return isletfile.Trusted(keys, organization.RevokedKeys), nil
}

func (t *policyTransfer) imageDirectory(person, print string) string {
	common := t.islets.images
	if source, ok := t.exportSources[person]; ok {
		private := filepath.Join(source.path, "islets", "references", "images")
		if isletimages.Has(private, print) {
			return private
		}
	}
	return common
}
