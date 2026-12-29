package agentclient

import (
	"encoding/hex"
	"strings"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Health is the state of a system VM, of the lock of the modules, of
// AppArmor, of libvirt, of the journal or of the disk, as osixia-atoll-agent tells it in each
// response, for the anomaly of the bars (ARCHITECTURE.md 10.7): its
// identifier, its state and the fingerprint of its image, empty without
// one.
type Health struct {
	ID          string
	State       string
	Fingerprint string
}

// healthOf keeps the states the agent gives, all or none: at most one of
// each known system VM, on our ISO the lock of the modules not set
// ("modules", ARCHITECTURE.md 6.0.1), and in an added session AppArmor off
// ("apparmor", ARCHITECTURE.md 10), libvirt that no longer answers
// ("libvirt", ARCHITECTURE.md 10.7), the journal that no longer writes
// ("journal", ARCHITECTURE.md 13.2), a sector refused by the authenticated
// disk ("disk", ARCHITECTURE.md 6.0.1), files taken back by a return to the
// version before ("state", ARCHITECTURE.md 13.3), each fingerprint a SHA-256 in lowercase
// hexadecimal. Anything else, from an agent that does not keep the
// contract, is no state, never a problem made up.
func healthOf(in []*agentv1.DiagnosticComponent) []Health {
	if len(in) > 9 {
		return nil
	}
	out := make([]Health, 0, len(in))
	for _, c := range in {
		if c == nil || c.Version != "" || len(c.Tools) != 0 {
			return nil
		}
		switch c.Id {
		case "usbvm", "vpnvm", "fwvm", "netvm":
		case "modules", "apparmor", "libvirt", "journal", "disk", "state":
			if c.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED || c.Fingerprint != "" {
				return nil
			}
		default:
			return nil
		}
		if _, err := hex.DecodeString(c.Fingerprint); err != nil || c.Fingerprint != "" && (len(c.Fingerprint) != 64 || strings.ToLower(c.Fingerprint) != c.Fingerprint) {
			return nil
		}
		for _, seen := range out {
			if seen.ID == c.Id {
				return nil
			}
		}
		out = append(out, Health{ID: c.Id, State: healthState(c.State), Fingerprint: c.Fingerprint})
	}
	return out
}

func healthState(state agentv1.DiagnosticState) string {
	switch state {
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY:
		return "ready"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE:
		return "unavailable"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED:
		return "disabled"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING:
		return "starting"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED:
		return "failed"
	default:
		return "unknown"
	}
}

// Health gives the state of the system VMs the agent last told; nil while
// it does not answer.
func (c *Client) Health() []Health {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return nil
	}
	return append([]Health(nil), c.health...)
}
