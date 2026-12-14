// Package installmedia is what the ISO of Osixia Atoll tells its installer
// (ARCHITECTURE.md 6.0, « Ce que démarre l’ISO »): written by
// osixia-atoll-system into the system of the installation, which dm-verity
// checks against the root hash of the installation UKI, and read by
// osixia-atoll-install. What the installer then takes from the ISO's ISO 9660
// filesystem, which nothing checks, is checked against it: the commit pulled
// from the repository, the UKIs by their SHA-256.
package installmedia

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Path is where the manifest is, in the system of the installation.
const Path = "/usr/lib/osixia-atoll/install/manifest.json"

// Under the ISO 9660 filesystem: the OSTree repository and the UKIs.
const (
	RepoDir = "repo"
	UKIDir  = "uki"
)

// maxSize bounds the manifest read.
const maxSize = 4096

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
	ukiPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9.~+-]{0,127}\.efi$`)
)

// Validate checks every field, so that none reaches a path or a command
// unchecked.
func (m Manifest) Validate() error {
	switch {
	case !versionPattern.MatchString(m.Version):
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
		if !ukiPattern.MatchString(u.Name) || !hex64.MatchString(u.SHA256) {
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
	return append(b, '\n'), nil
}

// Decode reads a manifest strictly: bounded, no unknown field, nothing
// after it, every field checked.
func Decode(r io.Reader) (Manifest, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return Manifest{}, err
	}
	if len(b) > maxSize {
		return Manifest{}, errors.New("manifest too large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var m Manifest
	if err := d.Decode(&m); err != nil {
		return Manifest{}, err
	}
	if d.More() {
		return Manifest{}, errors.New("data after the manifest")
	}
	return m, m.Validate()
}
