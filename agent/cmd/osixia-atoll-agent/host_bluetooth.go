package main

import (
	"context"

	"github.com/osixia/atoll/agent/internal/hostbt"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withHostBluetooth serves ACTION_HOST_BLUETOOTH_PAIR: the pairing the
// person starts and ends from Osixia Atoll while the computer keeps its
// Bluetooth, which osixia-atoll-agent, pairing agent of BlueZ, alone
// accepts (hostbt, ARCHITECTURE.md 10.4).
func withHostBluetooth(call func(context.Context, *agentv1.Request) *agentv1.Response, agent *hostbt.Agent) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_HOST_BLUETOOTH_PAIR {
			return call(ctx, r)
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if r.Enabled {
			if err := agent.Start(ctx, r.Id); err != nil {
				response.Error = err.Error()
			}
			return response
		}
		response.PairingRefusal = agent.End(ctx, r.Id)
		return response
	}
}
