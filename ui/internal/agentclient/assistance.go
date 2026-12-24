package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Assistance is where the last request for assistance of the person is
// (ARCHITECTURE.md 7.3): Waiting to leave, and Received, when her
// organization had the last one, in milliseconds, 0 for none.
type Assistance struct {
	Waiting  bool  `json:"waiting"`
	Received int64 `json:"received"`
}

func assistance(a *agentv1.Assistance) Assistance {
	return Assistance{Waiting: a.GetWaiting(), Received: max(a.GetReceivedUnix(), 0) * 1000}
}

// Assistance is what was last told, the zero value without an MDM or
// without the agent.
func (c *Client) Assistance() Assistance {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || !c.managed {
		return Assistance{}
	}
	return c.assistance
}

// AskAssistance gives the agent text for the organization of the person.
func (c *Client) AskAssistance(ctx context.Context, text string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ASK_ASSISTANCE, AssistanceText: text})
}
