package desktop

import "github.com/osixia/atoll/contracts/policy"

// SetAdminCodeRequired makes this computer require an administrator code,
// or no longer (ARCHITECTURE.md 12.10), in the administrator mode;
// osixia-atoll-agent decides, refusing it against a lock of the MDM, and
// closes the reserved functions while the code required is not chosen.
func (p *API) SetAdminCodeRequired(required bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.AdminCodeRequired = &policy.Setting[bool]{Value: required}
		return nil
	})
}
