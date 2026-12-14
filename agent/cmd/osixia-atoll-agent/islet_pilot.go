package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// isletPilotUUID is the form of a libvirt domain UUID.
var isletPilotUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func pausePilotIslet(ctx context.Context, virsh func(context.Context, string) ([]byte, error)) error {
	state, err := readPilotIsletState(ctx, virsh)
	if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING {
		_, err = virsh(ctx, "suspend")
		if err == nil {
			state, err = readPilotIsletState(ctx, virsh)
		}
	}
	if err == nil && state != agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED && state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
		return errors.New("La mise en pause de l’îlot n’a pas pu être confirmée.")
	}
	return err
}

func readPilotIsletState(ctx context.Context, virsh func(context.Context, string) ([]byte, error)) (agentv1.PilotIsletState, error) {
	out, err := virsh(ctx, "domstats")
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		state, ok := strings.CutPrefix(strings.TrimSpace(line), "state.state=")
		if !ok {
			continue
		}
		switch state {
		case "3", "7": // paused, suspended by guest
			return agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED, nil
		case "5", "6": // shut off, crashed
			return agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF, nil
		case "1", "2", "4": // running, blocked, shutting down
			return agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING, nil
		default:
			return 0, fmt.Errorf("unsupported libvirt state %q", state)
		}
	}
	return 0, errors.New("missing libvirt domain state")
}
