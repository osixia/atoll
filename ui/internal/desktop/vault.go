package desktop

import (
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// vault is the vault of the person (ARCHITECTURE.md 6.0.1), for the page
// Protection.
func (a *App) vault() agentclient.Vault {
	if a.Agent == nil {
		return agentclient.Vault{}
	}
	return a.Agent.Vault()
}
