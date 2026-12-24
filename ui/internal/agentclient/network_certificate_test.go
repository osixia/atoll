package agentclient

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Every state has its word; absent, nothing is shown.
func TestNetworkCertificate(t *testing.T) {
	seen := map[string]bool{}
	for n := range agentv1.NetworkCertificateState_name {
		if n == 0 {
			continue
		}
		c := &Client{}
		c.publish(0, &agentv1.Response{NetworkCertificate: &agentv1.NetworkCertificate{State: agentv1.NetworkCertificateState(n), Request: "r", Until: 7}}, nil)
		state, _ := c.Snapshot()
		got := state.NetworkCertificate
		if got == nil || got.State == "" || seen[got.State] || got.Request != "r" || got.Until != 7 {
			t.Fatalf("%d: %+v", n, got)
		}
		seen[got.State] = true
		c.publish(0, &agentv1.Response{}, nil)
		if state, _ = c.Snapshot(); state.NetworkCertificate != nil {
			t.Fatal("kept once gone")
		}
	}
}
