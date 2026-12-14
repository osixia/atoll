package vpn

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

func splitSample() *agentv1.StoredState {
	return &agentv1.StoredState{Version: stateVersion,
		Vpns: []*agentv1.Vpn{
			{Id: "aaaaaaaaaaaa", Policy: "bureau", PrivateKey: "computer key", Uses: []*agentv1.Use{{Environment: HostEnvironment}, {Environment: "islet-1", On: true}}},
			{Id: "bbbbbbbbbbbb", Policy: "ikev2", Ikev2: &agentv1.Ikev2{Identity: "marie", Password: "secret"}, Uses: []*agentv1.Use{{Environment: "islet-1"}}},
			{Id: "cccccccccccc", Name: "Maison", PrivateKey: "person key", Uses: []*agentv1.Use{{Environment: HostEnvironment}, {Environment: "islet-2"}}},
		},
		Places:      []*agentv1.Place{{Id: "dddddddddddd", Policy: "siege", Uses: []*agentv1.Use{{Environment: "islet-1"}}}},
		TunnelsOnly: []string{HostEnvironment, "islet-1"}, LocalNetwork: []string{"islet-2"}, NoNetwork: []string{"islet-3"}, CaptureAllowed: []string{"islet-1"},
	}
}

// Split, the computer keeps no network at all, those of the policy
// neither, with their keys: they are the person's, whole; merged, the
// same state. Without the person, no network.
func TestSplitState(t *testing.T) {
	computer, person := splitState(splitSample())
	if len(computer.Vpns) != 0 || len(computer.Places) != 0 || len(computer.LocalNetwork) != 0 || len(computer.NoNetwork) != 0 {
		t.Fatalf("networks at the computer: %v", computer)
	}
	if len(computer.TunnelsOnly) != 1 || computer.TunnelsOnly[0] != HostEnvironment {
		t.Fatalf("the computer without direct Internet lost: %v", computer.TunnelsOnly)
	}
	if !proto.Equal(normalized(mergeState(computer, person)), normalized(splitSample())) {
		t.Fatalf("merged:\n%v\nwant:\n%v", mergeState(computer, person), splitSample())
	}
	if alone := mergeState(computer, nil); len(alone.Vpns) != 0 || len(alone.Places) != 0 {
		t.Fatalf("computer alone: %v", alone)
	}
	// Two people: the networks of one never in the part of the other.
	_, other := splitState(&agentv1.StoredState{Version: stateVersion})
	if m := mergeState(computer, other); len(m.Vpns) != 0 {
		t.Fatalf("networks of another person: %v", m.Vpns)
	}
}

// normalized orders what merging may order otherwise.
func normalized(s *agentv1.StoredState) *agentv1.StoredState {
	s = proto.Clone(s).(*agentv1.StoredState)
	for _, v := range s.Vpns {
		sortUses(v.Uses)
	}
	for _, p := range s.Places {
		sortUses(p.Uses)
	}
	for _, l := range []*[]string{&s.TunnelsOnly, &s.LocalNetwork, &s.NoWired, &s.NoWifi, &s.CaptureAllowed, &s.NoNetwork} {
		sortStrings(*l)
		if len(*l) == 0 {
			*l = nil
		}
	}
	return s
}

func sortUses(u []*agentv1.Use) {
	for i := range u {
		for j := i + 1; j < len(u); j++ {
			if u[j].Environment < u[i].Environment {
				u[i], u[j] = u[j], u[i]
			}
		}
	}
}

func sortStrings(s []string) {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}
