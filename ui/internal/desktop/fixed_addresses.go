package desktop

import "github.com/osixia/atoll/contracts/policy"

// SetOwnAddresses, in the administrator mode, permits or forbids to enter a
// fixed address on this computer (ARCHITECTURE.md 11.6.3).
func (p *API) SetOwnAddresses(allowed bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.LocalAddresses = &policy.Setting[bool]{Value: allowed}
		return nil
	})
}

// DropGivenAddresses, in the administrator mode, no longer uses the fixed
// addresses of the MDM, when it left them to the administrator.
func (p *API) DropGivenAddresses() error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.FixedAddresses = nil
		return nil
	})
}
