package vpn

import (
	"bytes"
	"log"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Each change of a tunnel is written once, by its identifier and words of a
// closed list; one that comes and goes is grouped.
func TestTunnelAudit(t *testing.T) {
	mdmjournal.FlushRepeated()
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	t.Cleanup(func() { mdmjournal.FlushRepeated(); log.SetOutput(writer); log.SetFlags(flags) })

	const id = "0123456789ab"
	v := testVPN()
	v.Id = id
	s := &Service{effective: []*agentv1.Vpn{v}}
	step := func(link, failure string, want ...string) {
		t.Helper()
		out.Reset()
		v.Link, v.Failure = link, failure
		s.auditTunnels()
		s.auditTunnels()
		text := ""
		for _, w := range want {
			text += "tunnel id=" + id + " " + w + "\n"
		}
		if out.String() != text {
			t.Fatalf("%s: %q, want %q", link, out.String(), text)
		}
	}
	step("off", "")
	step("connecting", "")
	step("failed", unansweredFailure, "state=failed reason=no-answer")
	// The tries that follow say nothing new.
	step("connecting", "")
	step("failed", unansweredFailure)
	step("failed", refusedFailure, "state=failed reason=refused")
	step("failed", untrustedFailure, "state=failed reason=server-untrusted")
	step("failed", "Le Wi-Fi « Maison » n’a pas Internet.", "state=failed reason=network")
	step("on", "", "state=up")
	step("connecting", "", "state=down reason=lost")
	step("internal", "", "state=direct")
	step("off", "", "state=down reason=ended")

	// Unstable: the same lines, held back and counted.
	out.Reset()
	for range 20 {
		for _, link := range []string{"on", "connecting"} {
			v.Link = link
			s.auditTunnels()
		}
	}
	mdmjournal.FlushRepeated()
	if n := strings.Count(out.String(), "\n"); n > 5 || !strings.Contains(out.String(), "state=up repeated=20") {
		t.Fatalf("%d lines: %q", n, out.String())
	}

	// Gone with its person, and an identifier that is not one.
	v.Link = "on"
	s.auditTunnels()
	out.Reset()
	s.effective = []*agentv1.Vpn{{Id: "x\ntunnel", Link: "on"}}
	s.auditTunnels()
	mdmjournal.FlushRepeated()
	if !strings.Contains(out.String(), "tunnel id="+id+" state=down reason=ended\n") || strings.Contains(out.String(), "x\n") {
		t.Fatalf("%q", out.String())
	}
	for _, secret := range []string{v.Name, v.Endpoint, v.PrivateKey, v.PeerKey, "Maison"} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("%q written", secret)
		}
	}
}

// Every reason of a tunnel down is of the list the MDM is given.
func TestTunnelReasonsGiven(t *testing.T) {
	for _, reason := range append(slices.Collect(maps.Values(failureWords)), "network") {
		e, ok := mdmjournal.Event(mdmjournal.Record{Kind: "tunnel", Fields: map[string]string{"state": "failed", "reason": reason}})
		if !ok || e.GetTunnelChange().Failure == 0 {
			t.Errorf("%s: %v", reason, e)
		}
	}
}
