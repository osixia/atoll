// Package installmedia is what the ISO of Osixia Atoll tells its installer
// (ARCHITECTURE.md 6.0, « Ce que démarre l’ISO »): written by
// osixia-atoll-system into the system of the installation, which dm-verity
// checks against the root hash of the installation UKI, and read by
// osixia-atoll-install. What the installer then takes from the ISO's ISO 9660
// filesystem, which nothing checks, is checked against it: the commit pulled
// from the repository, the UKIs by their SHA-256.
package installmedia

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/osixia/atoll/contracts/strictjson"
)

// Path is where the manifest is, in the system of the installation.
const Path = "/usr/lib/osixia-atoll/install/" + ManifestName

// Under the ISO 9660 filesystem: the OSTree repository and the UKIs.
const (
	RepoDir = "repo"
	UKIDir  = "uki"
	// The same update files accompany the UKIs online and on removable media.
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig"
	TrustName     = "trust.json"
	MaxTrustSize  = 512 << 10
)

// MaxManifestSize bounds the manifest read.
const MaxManifestSize = 4096

// Manifest names the version on the ISO.
type Manifest struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Ref     string `json:"ref"`
	Commit  string `json:"commit"`
	// UKIs by slot (a, b): the file in UKIDir and its SHA-256.
	UKIs map[string]UKI `json:"ukis"`
}

// UKI is one of the signed UKIs of the installed system.
type UKI struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

var (
	versionPattern = regexp.MustCompile(`^[0-9][0-9A-Za-z.~+-]{0,63}$`)
	namePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	refPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_-]*){0,7}$`)
	hex64          = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// UKIName binds the file name to the version and boot slot.
func UKIName(version, slot string) string {
	return fmt.Sprintf("osixia-atoll-%s-%s.efi", version, slot)
}

// LoaderConf is systemd-boot's loader.conf on the EFI partition
// (ARCHITECTURE.md 6.0.1, « Chaîne renforcée »): no menu, the default
// UKI at once, and no editor of the command line, which without Secure
// Boot would let whoever holds the keyboard change the kernel's options
// (BP-028 R5); under Secure Boot, systemd-stub ignores a command line
// given to a signed UKI that has its own.
const LoaderConf = "timeout 0\neditor no\n"

// ValidVersion reports whether a system IMAGE_VERSION can be used in a file name.
func ValidVersion(version string) bool { return versionPattern.MatchString(version) }

// Validate checks every field, so that none reaches a path or a command
// unchecked.
func (m Manifest) Validate() error {
	switch {
	case !ValidVersion(m.Version):
		return fmt.Errorf("version %q", m.Version)
	case !namePattern.MatchString(m.OS):
		return fmt.Errorf("os %q", m.OS)
	case !refPattern.MatchString(m.Ref):
		return fmt.Errorf("ref %q", m.Ref)
	case !hex64.MatchString(m.Commit):
		return fmt.Errorf("commit %q", m.Commit)
	case len(m.UKIs) != 2:
		return errors.New("two UKIs expected, slots a and b")
	}
	for _, slot := range []string{"a", "b"} {
		u, ok := m.UKIs[slot]
		if !ok {
			return fmt.Errorf("no UKI for slot %s", slot)
		}
		if u.Name != UKIName(m.Version, slot) || !hex64.MatchString(u.SHA256) {
			return fmt.Errorf("UKI of slot %s: %q", slot, u.Name)
		}
	}
	return nil
}

// Encode writes the manifest, checked first.
func (m Manifest) Encode() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(b)+1 > MaxManifestSize {
		return nil, errors.New("manifest too large")
	}
	return append(b, '\n'), nil
}

// Decode reads a manifest strictly: bounded, no unknown field, nothing
// after it, every field checked.
func Decode(r io.Reader) (Manifest, error) {
	b, err := readManifest(r)
	if err != nil {
		return Manifest{}, err
	}
	return decodeManifest(b)
}

func readManifest(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxManifestSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxManifestSize {
		return nil, errors.New("manifest too large")
	}
	return b, nil
}

// Verify reads the detached signature and authenticates the exact bytes
// before interpreting any field. The key must come from local trust policy.
func Verify(document, signature io.Reader, trusted ed25519.PublicKey) (Manifest, error) {
	if len(trusted) != ed25519.PublicKeySize {
		return Manifest{}, errors.New("invalid system public key")
	}
	sig, err := io.ReadAll(io.LimitReader(signature, ed25519.SignatureSize+1))
	if err != nil {
		return Manifest{}, err
	}
	if len(sig) != ed25519.SignatureSize {
		return Manifest{}, errors.New("invalid manifest signature length")
	}
	b, err := readManifest(document)
	if err != nil {
		return Manifest{}, err
	}
	if !ed25519.Verify(trusted, b, sig) {
		return Manifest{}, errors.New("invalid system manifest signature")
	}
	return decodeManifest(b)
}

func decodeManifest(b []byte) (Manifest, error) {
	var m Manifest
	if err := strictjson.Unmarshal(b, &m); err != nil {
		return Manifest{}, err
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}
