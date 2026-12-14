// Package capability validates untrusted announcements without linking the
// signing or installation machinery into the confined guest gateway.
package capability

import (
	"errors"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/isletarch"
)

func CheckCapability(c *updatev1.Capability) error {
	if c == nil || !isletarch.Valid(c.System, c.Architecture) || c.UpdaterProtocol != 1 || len(c.Sha256) != 32 || c.Sequence == 0 {
		return errors.New("invalid update capability")
	}
	return nil
}
