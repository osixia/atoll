package main

import (
	"context"
	"strings"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// managedStates reads the states of every domain in one virsh, as the
// interface polls them, and answers those of the open person's islets only.
// An islet seen off has its audio server and TPM emulator stopped, even one
// turned off from inside; locked, at the next state read unlocked.
func managedStates(ctx context.Context, domains *managedIslets, owners *envlist.List, current string, station *stationLock, islets []string) *agentv1.Response {
	ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	out, err := sysvm.Virsh(ctx, nil, "domstats", "--state", "--raw")
	if err != nil {
		return &agentv1.Response{Error: "L’état des îlots est indisponible."}
	}
	byName, seen := parseDomainStates(string(out))
	states := map[string]agentv1.PilotIsletState{}
	for id, d := range domains.all() {
		if d.owner != current || !owners.Owned(id, current) {
			continue
		}
		state, ok := byName[agentipc.EnvironmentDomain(id)]
		if !d.ready.Load() {
			// Reuse this poll. The individual check also matches the UUID.
			if d.incompatible.Load() {
				if !seen[agentipc.EnvironmentDomain(id)] {
					states[id] = agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT
				} else if state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					states[id] = state
				}
			}
			continue
		}
		if !ok {
			// Its VM is gone from libvirt: nothing to close, the interface
			// may let it be removed (removeDomain bears the missing VM).
			// One libvirt still has, in a state not read, stays unknown.
			if !seen[agentipc.EnvironmentDomain(id)] {
				states[id] = agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT
			}
			continue
		}
		if state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF && d.boot.restarting.Load() {
			// Started again by osixia-atoll-agent after a restart of its
			// guest (relaunch): its window stays.
			state = agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING
		}
		states[id] = state
		if state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF && station != nil && d.op.TryLock() {
			d.stopCompanionsSeenOff(station)
			d.op.Unlock()
		}
	}
	// Those the interface has that have no VM here and none to come.
	for _, id := range islets {
		if _, known := states[id]; !known && len(states) < maxManagedStates && domains.registered(id) == nil && withoutVM(owners, id, current) {
			states[id] = agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT
		}
	}
	return &agentv1.Response{ManagedIsletStates: states}
}

// maxManagedStates bounds the answer, whatever the interface lists.
const maxManagedStates = 1000

// stopCompanionsSeenOff stops the services of an islet seen off. Locked,
// they wait for the first state read unlocked: nothing touches the vault
// meanwhile. The caller holds d.op.
func (d *managedIslet) stopCompanionsSeenOff(station *stationLock) {
	station.transitions.Lock()
	defer station.transitions.Unlock()
	if d.companions && station.phaseNow() == agentv1.StationLock_PHASE_UNSPECIFIED {
		_ = d.stopCompanions()
	}
}

func (d *managedIslet) unavailableState(ctx context.Context, id string) agentv1.PilotIsletState {
	if d.incompatible.Load() {
		virsh, err := managedDomain(ctx, id, d.uuid)
		if err == nil {
			state, err := readPilotIsletState(ctx, virsh)
			if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
				return state
			}
			return 0
		}
	}
	if managedDomainGone(ctx, id) {
		return agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT
	}
	return 0
}

// managedDomainGone tells whether libvirt answers without the VM of the
// islet id. A libvirt that does not answer tells nothing: not gone.
func managedDomainGone(ctx context.Context, id string) bool {
	ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	out, err := sysvm.Virsh(ctx, nil, "domstats", "--state", "--raw")
	if err != nil {
		return false
	}
	_, seen := parseDomainStates(string(out))
	return !seen[agentipc.EnvironmentDomain(id)]
}

// parseDomainStates reads `virsh domstats --state --raw`: the states it
// knows, and every domain seen. A state it does not know leaves the domain
// out of the states, unknown to the interface, but seen.
func parseDomainStates(out string) (map[string]agentv1.PilotIsletState, map[string]bool) {
	states, seen := map[string]agentv1.PilotIsletState{}, map[string]bool{}
	name := ""
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "Domain: '"); ok {
			name = strings.TrimSuffix(rest, "'")
			seen[name] = true
			continue
		}
		if code, ok := strings.CutPrefix(line, "state.state="); ok && name != "" {
			if state, err := readPilotIsletState(context.Background(), func(context.Context, string) ([]byte, error) {
				return []byte("state.state=" + code), nil
			}); err == nil {
				states[name] = state
			}
		}
	}
	return states, seen
}
