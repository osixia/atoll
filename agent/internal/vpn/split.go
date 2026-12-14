package vpn

import (
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// The state of the network has two parts (ARCHITECTURE.md 2.1): the
// person's, in their space, every private network and place (those of their
// policy too, with the key of this computer for them, its enrolment and what
// the computer itself uses of them; their own; their account on one that
// signs in by person) and the settings of their islets; the computer keeps
// only whether it goes without direct Internet. Each person has their own:
// opening the space of one never takes the networks of another.

// ofPolicy tells a network or a place the policy gives.
func ofPolicy(policy string) bool { return policy != "" }

func hostUse(u *agentv1.Use) bool { return u.GetEnvironment() == HostEnvironment }

func envsOf(envs []string, host bool) []string {
	var out []string
	for _, e := range envs {
		if (e == HostEnvironment) == host {
			out = append(out, e)
		}
	}
	return out
}

// splitState gives the part of the computer and that of the person of state.
func splitState(state *agentv1.StoredState) (computer, person *agentv1.StoredState) {
	computer = &agentv1.StoredState{Version: state.Version, TunnelsOnly: envsOf(state.TunnelsOnly, true)}
	person = proto.Clone(state).(*agentv1.StoredState)
	person.TunnelsOnly = envsOf(state.TunnelsOnly, false)
	return computer, person
}

// mergeState puts the part of the person over that of the computer; none,
// no network at all, the computer keeping whether it goes without direct
// Internet.
func mergeState(computer, person *agentv1.StoredState) *agentv1.StoredState {
	state := &agentv1.StoredState{Version: computer.Version}
	if person != nil {
		state = proto.Clone(person).(*agentv1.StoredState)
		state.Version = computer.Version
		state.TunnelsOnly = envsOf(person.TunnelsOnly, false)
	}
	state.TunnelsOnly = append(envsOf(computer.TunnelsOnly, true), state.TunnelsOnly...)
	return state
}
