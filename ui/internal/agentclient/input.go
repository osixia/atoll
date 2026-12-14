package agentclient

import (
	"context"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Installation is how Osixia Atoll is installed, as osixia-atoll-agent last said;
// unspecified before its first answer, or with an older agent.
func (c *Client) Installation() agentv1.Installation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.installation
}

// Input is a copy of the keyboard and the mouse the computer keeps on our
// ISO, nil elsewhere.
func (c *Client) Input() *agentv1.InputSettings {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.input == nil {
		return nil
	}
	return proto.Clone(c.input).(*agentv1.InputSettings)
}

// SetInput gives osixia-atoll-agent the keyboard or the mouse settings to keep for
// the computer, on our ISO only.
func (c *Client) SetInput(ctx context.Context, s *agentv1.InputSettings) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: s})
}
