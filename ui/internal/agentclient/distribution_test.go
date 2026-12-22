package agentclient

import (
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestDistributionUndeclared(t *testing.T) {
	c := &Client{}
	if c.DistributionUndeclared() {
		t.Fatal("undeclared before any response")
	}
	c.publish(0, &agentv1.Response{DistributionUndeclared: true}, nil)
	if !c.DistributionUndeclared() {
		t.Fatal("notice of the agent lost")
	}
	// The agent away, nothing is said.
	c.publish(0, nil, errors.New("away"))
	if c.DistributionUndeclared() {
		t.Fatal("notice kept while the agent is away")
	}
	c.publish(0, &agentv1.Response{}, nil)
	if c.DistributionUndeclared() {
		t.Fatal("notice kept after the agent stopped saying it")
	}
}
