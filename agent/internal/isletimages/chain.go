package isletimages

import (
	"errors"
	"os"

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
	return walkChain(dir, common, print, uint32(os.Geteuid()), nil)
}

// ChainOf is Chain for the images owner keeps (HasOf).
func ChainOf(dir, common, print string, owner uint32) ([]string, error) {
	return walkChain(dir, common, print, owner, nil)
}

// CheckRevocations is for new additions only. An existing islet may still
// run when its publisher loses trust. Check the actual stored signature
// of every layer, even when the caller supplied an unsigned manifest.
func CheckRevocations(dir, common, print string, revoked []string) error {
	_, err := walkChain(dir, common, print, uint32(os.Geteuid()), func(where, hash string) error {
		return CheckSigner(where, hash, revoked)
	})
	return err
}

// CheckSigner also covers frozen images, whose parent is in frozen.json.
func CheckSigner(dir, print string, revoked []string) error {
	sig, err := ReadMetadata(dir, print, signatureFile, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrDisk
	}
	if isletfile.RevokedID(isletfile.SignerID(sig), revoked) {
		return isletfile.ErrRevoked
	}
	return nil
}

func walkChain(dir, common, print string, owner uint32, check func(string, string) error) ([]string, error) {
	var chain []string
	architecture := ""
	seen := map[string]bool{print: true}
	for {
		// Once the disk links to the common store its own relative parent
		// path resolves there, even if a private copy has the same print.
		if check != nil && dir != common && common != "" && linkedOf(dir, common, print, owner) {
			dir = common
		}
		if check != nil {
			if err := check(dir, print); err != nil {
				return nil, err
			}
		}
		m, err := keptManifest(dir, common, print, owner)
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
		if !HasOf(dir, print, owner) && !linkedOf(dir, common, print, owner) && !(dir == common && HasOf(common, print, owner)) {
			return nil, ErrChain
		}
		chain = append(chain, print)
	}
}

// keptManifest reads the manifest of the image of print kept in dir, or in
// common when dir links to it.
func keptManifest(dir, common, print string, owner uint32) (isletfile.Manifest, error) {
	where := dir
	if common != "" && dir != common && linkedOf(dir, common, print, owner) {
		where = common
	}
	raw, err := ReadMetadataOf(where, print, manifestFile, isletfile.MaxManifest, owner)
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
	parent, err := keptManifest(dir, common, child.From.SHA256, uint32(os.Geteuid()))
	if err != nil || parent.Architecture != child.Architecture || parent.Disk.Capacity != child.From.Capacity {
		return nil, ErrChain
	}
	return Chain(dir, common, child.From.SHA256)
}
