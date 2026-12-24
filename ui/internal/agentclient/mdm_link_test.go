package agentclient

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The link is told with an MDM alone, and its change alone tells the
// interface; without the agent, nothing is said.
func TestMDMLink(t *testing.T) {
	c := &Client{}
	c.publish(0, &agentv1.Response{}, nil)
	if _, managed := c.MDMLink(); managed {
		t.Fatal("a link without an MDM")
	}
	steps := []struct {
		link *agentv1.MdmLink
		want MDMLink
	}{
		{&agentv1.MdmLink{}, MDMLink{}},
		{&agentv1.MdmLink{Running: true}, MDMLink{Running: true}},
		{&agentv1.MdmLink{LastExchangeUnix: 1_800_000_000}, MDMLink{Last: 1_800_000_000_000}},
		{&agentv1.MdmLink{LastExchangeUnix: -4, Problem: agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_REMOVED}, MDMLink{Problem: "removed"}},
		{&agentv1.MdmLink{Problem: 99}, MDMLink{Problem: "server"}},
	}
	before := c.observe()
	for _, s := range steps {
		c.publish(0, &agentv1.Response{MdmLink: s.link}, nil)
		after := c.observe()
		notify, devices := before.changes(&after, false)
		if got, managed := c.MDMLink(); !managed || got != s.want || !notify || devices {
			t.Fatalf("%v: %+v, managed %v, told %v, devices %v", s.link, got, managed, notify, devices)
		}
		before = after
	}
	c.publish(0, nil, errTest{})
	if _, managed := c.MDMLink(); managed {
		t.Fatal("a link without the agent")
	}
	for p := range agentv1.MdmLinkProblem_name {
		if _, known := mdmProblems[agentv1.MdmLinkProblem(p)]; !known {
			t.Errorf("problem %d has no name", p)
		}
	}
}
