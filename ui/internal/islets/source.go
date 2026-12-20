package islets

import (
	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// This only selects the local path. osixia-atoll-agent independently verifies the
// signed registry evidence before deciding where it may publish a reference.
func (s *Store) personalSource(m isletfile.Manifest) bool {
	if s.sourceProof == nil || s.CommonKeys == nil {
		return true
	}
	c, err := catalog.Parse(s.sourceProof.Catalog, s.sourceProof.Signature, s.CommonKeys())
	if err != nil || m.Publisher == nil || c.Publisher != m.Publisher.ID {
		return true
	}
	for _, it := range c.Items {
		if it.Architecture == m.Architecture && it.Disk == m.Disk.SHA256 && it.Version == m.Version {
			return false
		}
	}
	return true
}
