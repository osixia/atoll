package agentclient

import (
	"context"
	"reflect"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestDiagnosticsDoesNotReplaceNetworkSnapshot(t *testing.T) {
	c, ipc := clientFixture()
	ctx := context.Background()
	if err := c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); err != nil {
		t.Fatal(err)
	}
	before, beforeTunnels := c.Snapshot()
	ipc.response = &agentv1.Response{Diagnostics: []*agentv1.DiagnosticComponent{{Id: "osixia-atoll-agent", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY}}}
	values, err := c.Diagnostics(ctx)
	if err != nil || len(values) != 1 {
		t.Fatalf("diagnostics: %v, %v", values, err)
	}
	after, afterTunnels := c.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(beforeTunnels, afterTunnels) || c.Tap("debian") != "at-env0" {
		t.Fatal("a partial diagnostic response replaced the network state")
	}
}
