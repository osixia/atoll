package desktop

import (
	"context"
	"log"
	"reflect"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// policy is the policy that applies, that of the person open, as osixia-atoll-agent
// keeps it (ARCHITECTURE.md 8). Until osixia-atoll-agent gave it, the islet files
// are refused: the policy could refuse them, and nothing else would.
func (a *App) policy() policy.Policy {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	if !a.policyKnown {
		return policy.Policy{IsletFilesDisabled: true}
	}
	return a.documents.Policy
}

// computer is the configuration of the computer, as osixia-atoll-agent keeps it
// (ARCHITECTURE.md 8.1); none until osixia-atoll-agent gave it.
func (a *App) computer() policy.Computer {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	return a.documents.Computer
}

// organizationNow is the configuration of the organisation, as osixia-atoll-agent
// keeps it; none until osixia-atoll-agent gave it.
func (a *App) organizationNow() policy.Organization {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	return a.documents.Organization
}

// organizationSees is what the MDM of the organisation sees of this
// computer, as osixia-atoll-agent says it.
func (a *App) organizationSees() string {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	return a.documents.OrganizationSees
}

// setDocuments takes d as osixia-atoll-agent gave them; it reports whether one
// changed.
func (a *App) setDocuments(d agentclient.Documents) bool {
	changed, _ := a.takeDocuments(d)
	return changed
}

// takeDocuments takes d, and tells whether one changed and whether they
// are the first osixia-atoll-agent gave.
func (a *App) takeDocuments(d agentclient.Documents) (changed, first bool) {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	first = !a.policyKnown
	changed = first || !reflect.DeepEqual(a.documents, d)
	a.documents, a.policyKnown = d, true
	return changed, first
}

// readDocumentsAgain reads the documents at once, rather than at the next
// change osixia-atoll-agent tells, and applies them when they changed.
func (a *App) readDocumentsAgain(ctx context.Context) {
	if d, err := a.Agent.ReadDocuments(ctx); err == nil && a.setDocuments(d) {
		go a.applyPolicy()
		go a.refreshIsletPlan()
	}
}

// followPolicy takes the policy osixia-atoll-agent gave, read again with each of
// its changes: it applies at once, without restarting the interface.
func (a *App) followPolicy() {
	d, ok := a.Agent.Documents()
	if !ok {
		return
	}
	notice := a.computer().DownloadNoticeMinutes()
	changed, first := a.takeDocuments(d)
	switch {
	case first:
		log.Printf("policy: given by osixia-atoll-agent")
	case changed:
		log.Printf("policy: changed")
		if d.Computer.DownloadNoticeMinutes() != notice {
			go a.refreshIsletPlan()
		}
	default:
		return
	}
	// And the settings it gives the computer.
	go a.applyPolicy()
	// The appearance it gives applies at once.
	a.applyIsletAppearance()
	a.refreshBackground()
	a.appearanceChanged()
	// The archipelagos it fixes apply, osixia-atoll-agent told them.
	go a.tellArchipelagos()
	a.emit("environments:changed", nil)
	// And the islets it requires come.
	a.installRequired()
}
