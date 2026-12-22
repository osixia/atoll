package agentclient

// OrganizationExport is how far the copy of the export folder beside an
// organization file taken at the welcome screen is, in percent
// (ARCHITECTURE.md 6.0, « Fichier d’organisation »); -1 without, and while
// the agent is away.
func (c *Client) OrganizationExport() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return -1
	}
	return c.organizationExport
}
