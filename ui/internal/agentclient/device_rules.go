package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// DeviceRules are the rules for the devices osixia-atoll-agent keeps and decides
// with (ARCHITECTURE.md 10.4), and whether it gave them: an agent that
// answered without them is older.
func (c *Client) DeviceRules() (*agentv1.DeviceRules, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deviceRules == nil {
		return &agentv1.DeviceRules{}, false
	}
	return proto.Clone(c.deviceRules).(*agentv1.DeviceRules), true
}

// SetDeviceRules gives osixia-atoll-agent the rules of the person for the devices;
// it takes back the devices they no longer let in.
func (c *Client) SetDeviceRules(ctx context.Context, rules *agentv1.DeviceRules) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: rules})
}
