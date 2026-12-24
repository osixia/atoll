package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// MDMLink is how the exchanges with the MDM of the organisation go
// (ARCHITECTURE.md 7.3), for « À propos »: Last, the last one that
// succeeded, in milliseconds, 0 for none yet; Problem, why the last one
// failed, "" otherwise.
type MDMLink struct {
	Last    int64  `json:"last"`
	Running bool   `json:"running"`
	Problem string `json:"problem"`
}

var mdmProblems = map[agentv1.MdmLinkProblem]string{
	agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_UNSPECIFIED: "",
	agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_UNREACHABLE: "unreachable",
	agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_SERVER:      "server",
	agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_CLOCK:       "clock",
	agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_ENROLLMENT:  "enrollment",
	agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_REMOVED:     "removed",
	agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_VERSION:     "version",
}

// mdmLink reads l, the zero value and false without an MDM. A problem
// this interface does not know still is one.
func mdmLink(l *agentv1.MdmLink) (MDMLink, bool) {
	if l == nil {
		return MDMLink{}, false
	}
	problem, known := mdmProblems[l.Problem]
	if !known {
		problem = "server"
	}
	return MDMLink{Last: max(l.LastExchangeUnix, 0) * 1000, Running: l.Running, Problem: problem}, true
}

// MDMLink is the link last told, false without an MDM or without the agent.
func (c *Client) MDMLink() (MDMLink, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || !c.managed {
		return MDMLink{}, false
	}
	return c.mdmLink, true
}

// SynchronizeMDM asks for an exchange now; the link tells how it goes.
func (c *Client) SynchronizeMDM(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SYNCHRONIZE_MDM})
}
