package isletimages

import (
	"errors"

	"github.com/osixia/atoll/contracts/isletfile"
)

// ErrChain refuses an image whose parents are not all kept, or too many
// (ARCHITECTURE.md 12.9).
var ErrChain = errors.New("Il manque à cet îlot un îlot dont il part.")

// Chain gives the prints of the images under the image of print kept in
// dir, its parent first, then the parent of its parent and so on, each read
// from the manifest kept beside it, never from its disk. dir may be the
// images of a person, whose parents may be links to common (UseCommon), read
// there. Each must be kept, isletfile.MaxChain at most.
func Chain(dir, common, print string) ([]string, error) {
	var chain []string
	architecture := ""
	seen := map[string]bool{print: true}
	for {
		m, err := keptManifest(dir, common, print)
		if err != nil {
			return nil, err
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
			return nil, ErrChain
		}
		seen[print] = true
		if !Has(dir, print) && !Linked(dir, common, print) && !(dir == common && Has(common, print)) {
			return nil, ErrChain
		}
		chain = append(chain, print)
	}
}

// keptManifest reads the manifest of the image of print kept in dir, or in
// common when dir links to it.
func keptManifest(dir, common, print string) (isletfile.Manifest, error) {
	where := dir
	if common != "" && dir != common && Linked(dir, common, print) {
		where = common
	}
	raw, err := ReadMetadata(where, print, manifestFile, isletfile.MaxManifest)
	if err != nil {
		return isletfile.Manifest{}, ErrChain
	}
	m, err := isletfile.ParseManifest(raw)
	if err != nil || m.Disk.SHA256 != print {
		return isletfile.Manifest{}, ErrDisk
	}
	return m, nil
}

// ParentChain additionally checks the edge from a child being imported.
func ParentChain(dir, common string, child isletfile.Manifest) ([]string, error) {
	if child.From == nil {
		return nil, nil
	}
	parent, err := keptManifest(dir, common, child.From.SHA256)
	if err != nil || parent.Architecture != child.Architecture || parent.Disk.Capacity != child.From.Capacity {
		return nil, ErrChain
	}
	return Chain(dir, common, child.From.SHA256)
}
