package agentclient

import (
	"context"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Diagnostics does not publish its partial response into the VPN/USB cache.
func (c *Client) Diagnostics(ctx context.Context) ([]*agentv1.DiagnosticComponent, error) {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	r, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})
	if err != nil {
		return nil, err
	}
	return r.GetDiagnostics(), nil
}
