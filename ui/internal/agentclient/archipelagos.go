package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// Archipelagos are those osixia-atoll-agent keeps, which decide with the policy
// whether two islets may send to each other; false before it told them.
func (c *Client) Archipelagos() (*agentv1.Archipelagos, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.archipelagos == nil {
		return &agentv1.Archipelagos{}, false
	}
	return proto.Clone(c.archipelagos).(*agentv1.Archipelagos), true
}

// SetArchipelagos gives osixia-atoll-agent the archipelagos of the person.
func (c *Client) SetArchipelagos(ctx context.Context, a *agentv1.Archipelagos) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ARCHIPELAGOS, Archipelagos: a})
}
