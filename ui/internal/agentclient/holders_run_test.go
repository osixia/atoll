package agentclient

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A change applied in the background tells the interface as soon as its
// trial waits for the confirmation.
func TestRunTellsTheTrial(t *testing.T) {
	c, ipc := clientFixture()
	ipc.response.Holdings = []*agentv1.Holding{{Function: agentv1.HeldFunction_HELD_FUNCTION_NETWORK, Holder: agentv1.Holder_HOLDER_COMPUTER, Changing: true}}
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	ipc.response.Holdings = []*agentv1.Holding{{Function: agentv1.HeldFunction_HELD_FUNCTION_NETWORK, Holder: agentv1.Holder_HOLDER_VM, TrialUntil: time.Now().Add(15 * time.Second).Unix(), TrialFrom: agentv1.Holder_HOLDER_COMPUTER}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { c.Run(ctx, func(bool) { cancel() }); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the trial did not notify the interface")
	}
	if h := c.Holdings(); len(h) != 1 || h[0].TrialUntil == 0 {
		t.Fatalf("holdings %+v", h)
	}
}
