package environments

import (
	"context"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// States reads the states of every islet from osixia-atoll-agent, which pilots them,
// in one call instead of one per islet. Individual operations keep their own
// fresh State checks; no reading is cached across operations or polls.
func (l *Libvirt) States(ctx context.Context) (map[string]State, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	states := map[string]State{}
	// The islets this interface has: those without a VM are told absent.
	var islets []string
	for _, e := range List() {
		if l.IsManaged(e.ID) {
			islets = append(islets, e.ID)
		}
	}
	r, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_STATES, Islets: islets})
	if err != nil {
		return states, err
	}
	for id, state := range r.GetManagedIsletStates() {
		switch state {
		case agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING:
			states[id] = StateRunning
		case agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED:
			states[id] = StatePaused
		case agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF:
			states[id] = StateOff
		case agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT:
			states[id] = StateAbsent
		}
	}
	return states, nil
}
