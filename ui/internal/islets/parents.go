package islets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/osixia/atoll/contracts/distribution"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Islets in layers (ARCHITECTURE.md 12.9): an islet may be a layer over
// another, its parent, whose image is kept like any other, common to the
// people or in the person's space, and may itself be a layer over another,
// isletfile.MaxChain under an islet at most. The disk of a layer names its
// parent by isletfile.LayerParent; osixia-atoll-agent keeps an image while
// an islet stands on it, even under a layer.

// SharedBaseBytes uses the installed catalog when an inactive libvirt
// definition omits its backing chain: what the islet id stands on, shared.
func (s *Store) SharedBaseBytes(id string) *uint64 {
	for _, record := range s.List() {
		if record.ID != id {
			continue
		}
		if record.Parent == "" {
			zero := uint64(0)
			return &zero
		}
		if !validPrint.MatchString(record.Parent) {
			return nil
		}
		chain, err := s.chain(record.Parent)
		if err != nil {
			return nil
		}
		var total uint64
		for _, print := range append([]string{record.Parent}, chain...) {
			info, err := os.Stat(s.ParentPath(print))
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || stat.Blocks < 0 || uint64(stat.Blocks) > math.MaxUint64/512 {
				return nil
			}
			allocated := uint64(stat.Blocks) * 512
			if total > math.MaxUint64-allocated {
				return nil
			}
			total += allocated
		}
		return &total
	}
	return nil
}

var validPrint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrNoParent refuses a layer whose parent this computer does not have yet.
type ErrNoParent struct{ Parent isletfile.Parent }

func (e ErrNoParent) Error() string {
	return fmt.Sprintf("Cet îlot part de « %s » (version %s) : ajoutez-le d’abord.", e.Parent.Name, e.Parent.Version)
}

// ErrParentKept tells that the image of the file was kept for the islets
// over it, as asked (As.ParentOnly): no islet was added.
var ErrParentKept = errors.New("parent kept")

// ParentPath is the disk of the image of print.
func (s *Store) ParentPath(print string) string {
	return filepath.Join(s.imagePath(print), referenceFile)
}

// Give the reason at preview and again at addition. Missing parents may
// still come from a catalog, where each is checked on import. The agent
// independently enforces the decision against the images it actually uses.
func (s *Store) checkRevocations(m isletfile.Manifest, signature []byte) error {
	var revoked []string
	if s.RevokedKeys != nil {
		revoked = s.RevokedKeys()
	}
	if len(revoked) == 0 && len(distribution.RevokedKeys) == 0 {
		return nil
	}
	for depth := 0; ; depth++ {
		if isletfile.RevokedID(isletfile.SignerID(signature), revoked) {
			return isletfile.ErrRevoked
		}
		if m.From == nil {
			return nil
		}
		if depth >= isletfile.MaxChain {
			return ErrRefused
		}
		print := m.From.SHA256
		parent, ok := s.manifestOf(print)
		if !ok {
			return nil
		}
		sig, err := readImageMetadata(s.imagePath(print), imageSignature, 4096)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return ErrRefused
		}
		m, signature = parent, sig
	}
}

func readImageMetadata(dir, name string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrRefused
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, ErrRefused
	}
	return data, nil
}

// manifestOf reads the manifest of the image of print kept here, as
// osixia-atoll-agent kept it.
func (s *Store) manifestOf(print string) (isletfile.Manifest, bool) {
	if !validPrint.MatchString(print) {
		return isletfile.Manifest{}, false
	}
	raw, err := readImageMetadata(s.imagePath(print), imageManifest, isletfile.MaxManifest)
	if err != nil {
		return isletfile.Manifest{}, false
	}
	m, err := isletfile.ParseManifest(raw)
	if err != nil || m.Disk.SHA256 != print || !exists(s.ParentPath(print)) {
		return isletfile.Manifest{}, false
	}
	return m, true
}

// chain gives the prints of the images under the image of print, its
// parent first, each kept here, isletfile.MaxChain at most.
func (s *Store) chain(print string) ([]string, error) {
	var chain []string
	architecture := ""
	seen := map[string]bool{print: true}
	for {
		m, ok := s.manifestOf(print)
		if !ok {
			return nil, errors.New("an image under a layer is missing")
		}
		if architecture != "" && m.Architecture != architecture {
			return nil, errors.New("images have different architectures")
		}
		architecture = m.Architecture
		if m.From == nil {
			return chain, nil
		}
		print = m.From.SHA256
		if seen[print] || len(chain) == isletfile.MaxChain {
			return nil, errors.New("too many images under a layer")
		}
		seen[print] = true
		chain = append(chain, print)
	}
}

// HasParent tells that the parent ref is kept here, of its capacity, with
// all that is under it.
func (s *Store) HasParent(ref isletfile.Parent) bool {
	m, ok := s.manifestOf(ref.SHA256)
	if !ok || m.Disk.Capacity != ref.Capacity {
		return false
	}
	chain, err := s.chain(ref.SHA256)
	return err == nil && len(chain) < isletfile.MaxChain
}

// keepParent keeps the image of the file f, its disk copied into prepared
// and checked as an islet's, then kept by osixia-atoll-agent, for an islet
// over it: no islet added. The caller holds s.importing.
func (s *Store) keepParent(ctx context.Context, f *isletfile.File, prepared string, report func(Progress)) error {
	m := f.Manifest
	ref := isletfile.Parent{Name: m.Name, Version: m.Version, SHA256: m.Disk.SHA256, Capacity: m.Disk.Capacity}
	if s.HasParent(ref) && !(s.KeepSource != nil && s.personalSource(m) && !exists(filepath.Join(s.Dir, "references", "images", m.Disk.SHA256, referenceFile))) {
		return ErrParentKept
	}
	parent := ""
	if m.From != nil {
		if base, ok := s.manifestOf(m.From.SHA256); !ok || base.Architecture != m.Architecture || !s.HasParent(*m.From) {
			return ErrNoParent{Parent: *m.From}
		}
		parent = m.From.SHA256
	}
	if err := s.importImage(ctx, f, parent, prepared, report, nil); err != nil {
		return err
	}
	return ErrParentKept
}

// InspectLayer checks the disk of a layer over the image of print parent as
// Inspect, but for its parent, which must be named
// isletfile.LayerParent(parent) and is never followed nor opened: qemu-img
// reads it without any backing file.
func InspectLayer(ctx context.Context, path string, capacity int64, parent string) error {
	ctx, cancel := context.WithTimeout(ctx, inspectWithin)
	defer cancel()
	out, err := confined(ctx, path, "info", "--output=json", "-f", "qcow2", path)
	if err != nil {
		return fmt.Errorf("info: %w", err)
	}
	var info inspection
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("info: %w", err)
	}
	if info.BackingFilename == "" {
		return errors.New("a layer without a parent")
	}
	if !validPrint.MatchString(parent) || info.BackingFilename != isletfile.LayerParent(parent) || info.BackingFormat != "qcow2" {
		return fmt.Errorf("a layer whose parent is %q, not the one of its manifest", info.BackingFilename)
	}
	info.BackingFilename, info.FullBackingFilename = "", ""
	if err := info.Check(capacity); err != nil {
		return err
	}
	// Its parent null: qemu-img opens the layer alone.
	opts, err := json.Marshal(map[string]any{"driver": "qcow2", "backing": nil, "file": map[string]string{"driver": "file", "filename": path}})
	if err != nil {
		return err
	}
	if _, err := confined(ctx, path, "check", "-q", "json:"+string(opts)); err != nil {
		return fmt.Errorf("check: %w", err)
	}
	return nil
}
