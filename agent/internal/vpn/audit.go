package vpn

import (
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// failureWords are the reasons of a tunnel down in the audit journal, a
// closed list; any other text is that of the network of the computer
// (Linux.Diagnose).
var failureWords = map[string]string{
	missingFailure:         "unavailable",
	asleepFailure:          "unavailable",
	unpreparedFailure:      "not-prepared",
	computerRefusedFailure: "refused",
	refusedFailure:         "refused",
	untrustedFailure:       "server-untrusted",
	algorithmsFailure:      "algorithms-refused",
	addressFailure:         "address-refused",
	unresolvedFailure:      "name-not-found",
	unansweredFailure:      "no-answer",
}

// auditTunnels writes in the audit journal each tunnel that came up, went
// down or failed since the last time, by its identifier alone: neither its
// name, nor its server, nor who uses it (ARCHITECTURE.md 13.2). A tunnel
// that connects again after a failure is written once up, or failing
// otherwise. With s.mu held.
func (s *Service) auditTunnels() {
	said := map[string]string{}
	for _, v := range s.effective {
		if !vpnvm.ValidID(v.Id) {
			continue
		}
		last := s.said[v.Id]
		now := tunnelWords(v, last)
		if now != "" {
			said[v.Id] = now
		}
		if now != "" && now != last {
			logTunnel(v.Id, now)
		} else if now == "" && isUp(last) {
			logTunnel(v.Id, "state=down reason=ended")
		}
	}
	for id, last := range s.said {
		if s.find(id) == nil && isUp(last) {
			logTunnel(id, "state=down reason=ended")
		}
	}
	s.said = said
}

func logTunnel(id, words string) { mdmjournal.LogRepeated("tunnel id=" + id + " " + words) }

const (
	tunnelUp = "state=up"
	// tunnelDirect is the office reached without the tunnel, the computer
	// proved there.
	tunnelDirect = "state=direct"
)

func isUp(words string) bool { return words == tunnelUp || words == tunnelDirect }

// tunnelWords is what the journal says of v, last being what it said: ""
// for a tunnel nobody uses.
func tunnelWords(v *agentv1.Vpn, last string) string {
	switch v.Link {
	case "on":
		return tunnelUp
	case "internal":
		return tunnelDirect
	case "failed":
		reason, ok := failureWords[v.Failure]
		if !ok {
			reason = "network"
		}
		return "state=failed reason=" + reason
	case "connecting":
		if isUp(last) {
			return "state=down reason=lost"
		}
		return last
	}
	return ""
}
