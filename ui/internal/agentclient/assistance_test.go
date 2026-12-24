package agentclient

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The request is told with an MDM alone, and its change tells the interface.
func TestAssistance(t *testing.T) {
	c := &Client{}
	c.publish(0, &agentv1.Response{Assistance: &agentv1.Assistance{Waiting: true}}, nil)
	if got := c.Assistance(); got != (Assistance{}) {
		t.Fatalf("without an MDM: %+v", got)
	}
	c.publish(0, &agentv1.Response{MdmLink: &agentv1.MdmLink{}}, nil)
	before := c.observe()
	for _, s := range []struct {
		told *agentv1.Assistance
		want Assistance
	}{
		{&agentv1.Assistance{Waiting: true}, Assistance{Waiting: true}},
		{&agentv1.Assistance{ReceivedUnix: 1_800_000_000}, Assistance{Received: 1_800_000_000_000}},
		{&agentv1.Assistance{ReceivedUnix: -4, Waiting: true}, Assistance{Waiting: true}},
		{nil, Assistance{}},
	} {
		c.publish(0, &agentv1.Response{MdmLink: &agentv1.MdmLink{}, Assistance: s.told}, nil)
		after := c.observe()
		notify, _ := before.changes(&after, false)
		if got := c.Assistance(); got != s.want || !notify {
			t.Fatalf("%v: %+v, told %v", s.told, got, notify)
		}
		before = after
	}
	c.publish(0, nil, errTest{})
	if got := c.Assistance(); got != (Assistance{}) {
		t.Fatalf("without the agent: %+v", got)
	}
}
