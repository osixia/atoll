package agentclient

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

// SystemRestart is the delay to restart in for an update of the system
// ready, as osixia-atoll-agent decides of it (ARCHITECTURE.md 13.3, « Délai
// pour redémarrer »): Until (Unix ms), 0 without one; Soon, its last day and
// after; Blocked, past, no islet that is off opens.
type SystemRestart struct {
	Until   int64 `json:"restartUntil,omitempty"`
	Soon    bool  `json:"restartSoon,omitempty"`
	Blocked bool  `json:"restartNeeded,omitempty"`
}

func systemRestart(s *agentv1.SystemInstall) SystemRestart {
	if s.GetUntilUnix() <= 0 {
		return SystemRestart{}
	}
	return SystemRestart{Until: s.UntilUnix * 1000, Soon: s.Soon, Blocked: s.Blocked}
}

// SystemRestart gives the delay to restart; nothing while the agent does
// not answer.
func (c *Client) SystemRestart() SystemRestart {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return SystemRestart{}
	}
	return c.restart
}

// SystemSource is the name of the server of the organisation the updates of
// the system come from, as osixia-atoll-agent says it; empty without.
func (c *Client) SystemSource() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return ""
	}
	return c.source
}
