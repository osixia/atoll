// Package isletupdate decides, in osixia-atoll-agent, whether another version of an
// islet of a publisher may replace the one this computer has
// (ARCHITECTURE.md 12.9), as a pull of Docker by a tag: an islet in its
// state of base, or explicitly renewed when used; only the version the tag
// it follows names in its publisher’s catalog, signed by an admitted key;
// only by a manifest
// signed so, naming the same islet of his, of that version; and its disk,
// once downloaded, only when its print is that of the manifest. The
// interface brings the catalog, verified here.
package isletupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

var (
	ErrNotInBaseState = errors.New("islet not in its state of base")
	ErrUnverified     = errors.New("manifest not signed by a key admitted")
	ErrOtherIslet     = errors.New("manifest of another islet")
	ErrNotOffered     = errors.New("version not the one the tag names")
	ErrOlderCatalog   = errors.New("catalog older than the one that gave the islet its version")
	ErrNotTheParent   = errors.New("not the islet the layer names")
	ErrDisk           = errors.New("disk not the one of the manifest")
)

// PublisherKey returns the original signer's key only while still admitted.
// A frozen reference has no publisher updates. An older reservation without
// a pinned key cannot establish continuity of trust either.
func PublisherKey(entry envlist.Entry, keys []isletfile.Key) []isletfile.Key {
	if entry.Reference != "" || entry.PublisherKey == "" {
		return nil
	}
	for i, k := range keys {
		if k.Publisher == entry.Publisher && hex.EncodeToString(k.Public) == entry.PublisherKey {
			return keys[i : i+1]
		}
	}
	return nil
}

// Offered reads the catalog raw, signed sig, for the islet of entry: the
// version tag names there, and the date the catalog was generated. The
// catalog must be signed by one of keys for the publisher of entry, be no
// older than the one that gave entry its version (ARCHITECTURE.md 12.9)
// and name another version than that of entry.
func Offered(entry envlist.Entry, raw, sig []byte, keys []isletfile.Key, tag string) (string, time.Time, error) {
	return offered(entry, raw, sig, keys, tag, false)
}

// OfferedRenewal admits a used islet only for an explicit renewal. All
// catalog, publisher, date, tag and architecture checks are shared with
// Offered.
func OfferedRenewal(entry envlist.Entry, raw, sig []byte, keys []isletfile.Key, tag string) (string, time.Time, error) {
	return offered(entry, raw, sig, keys, tag, true)
}

func offered(entry envlist.Entry, raw, sig []byte, keys []isletfile.Key, tag string, renew bool) (string, time.Time, error) {
	if !entry.InBaseState() && !(renew && entry.Used()) {
		return "", time.Time{}, ErrNotInBaseState
	}
	keys = PublisherKey(entry, keys)
	if len(keys) == 0 {
		return "", time.Time{}, ErrUnverified
	}
	c, err := catalog.Parse(raw, sig, keys)
	if err != nil {
		return "", time.Time{}, err
	}
	if c.Publisher != entry.Publisher {
		return "", time.Time{}, ErrOtherIslet
	}
	// A server, a mirror or a key serving an older catalog, still signed,
	// does not bring back a version older than the one the islet has.
	if c.Generated.Unix() < entry.CatalogGenerated {
		return "", time.Time{}, ErrOlderCatalog
	}
	i := c.Tagged(entry.Arch(), func(it catalog.Item) bool { return it.Islet == entry.PublisherIslet }, tag)
	if i < 0 || c.Items[i].Version == entry.Version {
		return "", time.Time{}, ErrNotOffered
	}
	return c.Items[i].Version, c.Generated, nil
}

// Check verifies the manifest of the version want of the islet of entry,
// with its signature, against keys: what it gives may replace the islet,
// its disk still to match (Disk), the islet it is a layer over too when it
// names one (CheckParent).
func Check(entry envlist.Entry, manifest, signature []byte, keys []isletfile.Key, want string) (isletfile.Manifest, error) {
	return check(entry, manifest, signature, keys, want, false)
}

// CheckRenewal verifies the replacement for an explicitly renewed islet.
// This never authorizes retaining its old writable layer under a new image.
func CheckRenewal(entry envlist.Entry, manifest, signature []byte, keys []isletfile.Key, want string) (isletfile.Manifest, error) {
	return check(entry, manifest, signature, keys, want, true)
}

func check(entry envlist.Entry, manifest, signature []byte, keys []isletfile.Key, want string, renew bool) (isletfile.Manifest, error) {
	if !entry.InBaseState() && !(renew && entry.Used()) {
		return isletfile.Manifest{}, ErrNotInBaseState
	}
	m, verified, err := isletfile.VerifyManifest(manifest, signature, PublisherKey(entry, keys))
	if err != nil {
		return isletfile.Manifest{}, err
	}
	if !verified || m.Publisher == nil {
		return isletfile.Manifest{}, ErrUnverified
	}
	if m.Publisher.ID != entry.Publisher || m.Publisher.Islet != entry.PublisherIslet {
		return isletfile.Manifest{}, ErrOtherIslet
	}
	if m.Architecture != entry.Arch() || m.Version != want || m.Version == entry.Version {
		return isletfile.Manifest{}, ErrNotOffered
	}
	return m, nil
}

// CheckParent verifies the manifest of the islet m is a layer over (ARCHITECTURE.md
// 12.9): signed by a key admitted, whose disk is the one m names.
func CheckParent(m isletfile.Manifest, manifest, signature []byte, keys []isletfile.Key) (isletfile.Manifest, error) {
	b, verified, err := isletfile.VerifyManifest(manifest, signature, keys)
	if err != nil {
		return isletfile.Manifest{}, err
	}
	if !verified {
		return isletfile.Manifest{}, ErrUnverified
	}
	if m.From == nil || b.Architecture != m.Architecture || b.Disk.SHA256 != m.From.SHA256 || b.Disk.Capacity != m.From.Capacity {
		return isletfile.Manifest{}, ErrNotTheParent
	}
	return b, nil
}

// Disk verifies that the file at path is the disk of m: a regular file of
// owner, the session account that downloaded it, never followed through a
// link, of the size of the manifest, whose SHA-256 is that of the manifest.
// The path comes from the interface: osixia-atoll-agent, root, thus never reads a
// file the session could not, reads only what the manifest announces, and
// says nothing of a file but that it is not the disk.
func Disk(path string, m isletfile.Manifest, owner int) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrDisk
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != m.Disk.Size {
		return ErrDisk
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || owner < 0 || st.Uid != uint32(owner) {
		return ErrDisk
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, m.Disk.Size+1)); err != nil || n != m.Disk.Size {
		return ErrDisk
	}
	if hex.EncodeToString(h.Sum(nil)) != m.Disk.SHA256 {
		return ErrDisk
	}
	return nil
}
