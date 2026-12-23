// Package capability validates untrusted announcements without linking the
// signing or installation machinery into the confined guest gateway.
package capability

import (
	"errors"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/isletarch"
)

// Protocol is the version of the update mechanism of the islets this computer
// has packages for; MaxProtocol bounds the one an islet announces.
const (
	Protocol    = 1
	MaxProtocol = 255
)

// CheckCapability checks the form of an announcement. An islet whose update
// mechanism is of another version keeps its service: only its update is
// refused (ARCHITECTURE.md 13.1).
func CheckCapability(c *updatev1.Capability) error {
	if c == nil || !isletarch.Valid(c.System, c.Architecture) || c.UpdaterProtocol == 0 || c.UpdaterProtocol > MaxProtocol || len(c.Sha256) != 32 || c.Sequence == 0 {
		return errors.New("invalid update capability")
	}
	return nil
}
