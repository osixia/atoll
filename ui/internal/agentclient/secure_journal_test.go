package agentclient

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The key that waits is said, and its change alone tells the interface;
// without the agent, nothing waits.
func TestJournalKeyWaiting(t *testing.T) {
	c := &Client{}
	c.publish(0, &agentv1.Response{}, nil)
	before := c.observe()
	c.publish(0, &agentv1.Response{JournalKeyWaiting: true}, nil)
	after := c.observe()
	if notify, devices := before.changes(&after, false); !c.JournalKeyWaiting() || !notify || devices {
		t.Fatalf("waiting %v, told %v, devices %v", c.JournalKeyWaiting(), notify, devices)
	}
	c.publish(0, nil, errTest{})
	if c.JournalKeyWaiting() {
		t.Fatal("waiting without the agent")
	}
}

type errTest struct{}

func (errTest) Error() string { return "agent" }
