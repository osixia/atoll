package devhardware

import (
	"fmt"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Ready checks the authenticated agent's bounded diagnostic response, not
// Internet reachability or a successful VPN handshake.
func Ready(response *agentv1.Response, network bool) error {
	if response == nil {
		return fmt.Errorf("agent not available")
	}
	want := map[string]bool{"osixia-atoll-agent": false, "usbvm": false, "vpnvm": false, "fwvm": false, "netvm": false}
	for _, component := range response.Diagnostics {
		if component == nil {
			return fmt.Errorf("invalid component")
		}
		if seen, known := want[component.Id]; known {
			if seen {
				return fmt.Errorf("duplicate component %s", component.Id)
			}
			state := component.State
			// Each system VM holds its function as the page Protection
			// decides (ARCHITECTURE.md 11.6.5): disabled is the computer
			// holding it, chosen; one wanted but missing is unavailable.
			// Only a network VM given cards at installation is required.
			off := state == agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED && (component.Id != "netvm" || !network)
			if state != agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY && !off {
				return fmt.Errorf("%s: %s", component.Id, state)
			}
			want[component.Id] = true
		}
	}
	for _, id := range []string{"osixia-atoll-agent", "usbvm", "vpnvm", "fwvm", "netvm"} {
		if !want[id] {
			return fmt.Errorf("missing component %s", id)
		}
	}
	return nil
}
