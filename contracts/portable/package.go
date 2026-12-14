package portable

import (
	"encoding/hex"
	"path"
	"strings"
)

const PackageFormat = 1
const PackageName = ".atoll-import"
const MaxManifest = 2 << 20
const ExportStagePrefix = ".transfer-export-"

// ExportStage names the private preparation directory for a single export.
func ExportStage(id string) string {
	if len(id) != 26 {
		return ""
	}
	for _, c := range id {
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return ""
		}
	}
	return ExportStagePrefix + id
}

// Package is handed to the session only after all bytes are verified and
// inside its own vault. Private policy/network credentials are never here.
type Package struct {
	Format       int                 `json:"format"`
	PackageID    string              `json:"packageID"`
	Files        []File              `json:"files"`
	SourceIslets map[string]string   `json:"sourceIslets"`
	SourceLayers map[string][]string `json:"sourceLayers,omitempty"`
}

func (p Package) Validate() error {
	if p.Format != PackageFormat || len(p.SourceIslets) > 64 || len(p.SourceLayers) > 64 {
		return ErrInvalid
	}
	raw, err := hex.DecodeString(p.PackageID)
	if err != nil || len(raw) != 32 {
		return ErrInvalid
	}
	if err := ValidateAssets(p.Files); err != nil {
		return err
	}
	seen := map[string]bool{}
	for key, id := range p.SourceIslets {
		if !simple(key) || !simple(id) || seen[id] {
			return ErrInvalid
		}
		seen[id] = true
	}
	for key, layers := range p.SourceLayers {
		if _, ok := p.SourceIslets[key]; !ok || len(layers) > 32 {
			return ErrInvalid
		}
		seen := map[string]bool{}
		for _, hash := range layers {
			b, err := hex.DecodeString(hash)
			if err != nil || len(b) != 32 || strings.ToLower(hash) != hash || seen[hash] {
				return ErrInvalid
			}
			seen[hash] = true
		}
	}
	return nil
}
func simple(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// ValidateAssets bounds files that consumers decode automatically, before
// any reader can allocate according to an untrusted size.
func ValidateAssets(files []File) error {
	if len(files) >= MaxFiles {
		return ErrInvalid
	}
	if err := Validate(files); err != nil {
		return err
	}
	for _, f := range files {
		if len(f.Path) > 1000 || f.Path == PackageName || strings.HasPrefix(f.Path, PackageName+"/") || f.Path == ".osixia-atoll-agent" || strings.HasPrefix(f.Path, ".osixia-atoll-agent/") || strings.HasPrefix(f.Path, ".transfer-") {
			return ErrInvalid
		}
		switch f.Path {
		case "preferences.json":
			if f.Size > 256<<10 {
				return ErrInvalid
			}
		case "background.jpg":
			if f.Size > 16<<20 {
				return ErrInvalid
			}
		}
		if strings.HasPrefix(f.Path, "islets/") {
			switch path.Base(f.Path) {
			case "islet.json":
				if f.Size > 32<<10 {
					return ErrInvalid
				}
			case "frozen.json":
				if f.Size > 4096 {
					return ErrInvalid
				}
			case "manifest.json":
				if f.Size > 64<<10 {
					return ErrInvalid
				}
			case "manifest.sig":
				if f.Size > 4096 {
					return ErrInvalid
				}
			case "uefi-vars.fd":
				if f.Size > 64<<20 {
					return ErrInvalid
				}
			}
			if strings.Contains(f.Path, "/tpm/") && f.Size > 64<<20 {
				return ErrInvalid
			}
		}
	}
	return nil
}
