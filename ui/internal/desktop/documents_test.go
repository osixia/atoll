package desktop

import (
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// setPolicy, setComputer and setOrganization take one document as
// osixia-atoll-agent would give it, the others kept.
func (a *App) setPolicy(p policy.Policy) bool {
	return a.setDocuments(a.withDocument(func(d *agentclient.Documents) { d.Policy = p }))
}

func (a *App) setComputer(c policy.Computer) bool {
	return a.setDocuments(a.withDocument(func(d *agentclient.Documents) { d.Computer = c }))
}

func (a *App) setOrganization(o policy.Organization) bool {
	return a.setDocuments(a.withDocument(func(d *agentclient.Documents) { d.Organization = o }))
}

func (a *App) withDocument(change func(*agentclient.Documents)) agentclient.Documents {
	a.policyMu.Lock()
	d := a.documents
	a.policyMu.Unlock()
	change(&d)
	return d
}
