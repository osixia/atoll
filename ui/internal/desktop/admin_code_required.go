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

// SetAdminKeyRequired makes this computer require a security key of the
// administrator beside the code, or no longer, likewise. Required while none
// is registered, the mode closes until one is: the page registers one first.
func (p *API) SetAdminKeyRequired(required bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.AdminKeyRequired = &policy.Setting[bool]{Value: required}
		return nil
	})
}
