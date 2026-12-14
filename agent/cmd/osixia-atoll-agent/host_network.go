package main

import (
	"context"

	"github.com/osixia/atoll/agent/internal/hostnm"
	"github.com/osixia/atoll/agent/internal/netvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withHostNetwork adds to every response, while the computer keeps its
// cards, how it is connected and the Wi-Fi networks in range its
// NetworkManager may not join (hostnm), which the interface shows not
// allowed (ARCHITECTURE.md 11.6.5).
func withHostNetwork(call func(context.Context, *agentv1.Request) *agentv1.Response, networkNow func() *netvm.Manager, host *hostnm.Watcher) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if networkNow() != nil {
			return response
		}
		response.Medium = host.Medium()
		for _, f := range host.Refusals() {
			refusal := agentv1.HostWifiRefusal_HOST_WIFI_REFUSAL_FORBIDDEN
			if f.Unsupported {
				refusal = agentv1.HostWifiRefusal_HOST_WIFI_REFUSAL_UNSUPPORTED
			}
			response.HostWifi = append(response.HostWifi, &agentv1.HostWifi{Ssid: f.SSID, Refusal: refusal})
		}
		return response
	}
}
