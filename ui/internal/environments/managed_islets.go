package environments

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// IsManaged tells whether id is an islet: every islet is piloted by
// osixia-atoll-agent in the libvirt of the system (ARCHITECTURE.md 11.1).
func (l *Libvirt) IsManaged(id string) bool {
	return validIslet.MatchString(id)
}

// ManagedChanged has those who follow the islets read every state again,
// at a lifecycle event the agent told; it does not block.
func (l *Libvirt) ManagedChanged() {
	go l.lifecycle.resync()
}

func (l *Libvirt) managedCall(ctx context.Context, id string, action agentv1.Action) (*agentv1.Response, error) {
	return (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: action, Environment: id})
}

func (l *Libvirt) managedState(ctx context.Context, id string) (State, error) {
	r, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_STATE)
	if err != nil {
		log.Printf("environments: state of %s: %v", id, err)
		return StateUnknown, err
	}
	switch r.GetPilotIsletState() {
	case agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING:
		return StateRunning, nil
	case agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED:
		return StatePaused, nil
	case agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF:
		return StateOff, nil
	case agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT:
		// No VM here and none to come: nothing to close, it may be removed.
		return StateAbsent, nil
	default:
		return StateUnknown, errors.New("L’état de cet îlot est indisponible.")
	}
}

func (l *Libvirt) stopManaged(ctx context.Context, id string) error {
	r, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN)
	if err != nil {
		return err
	}
	stopAsked(ctx, time.Duration(r.GetCloseSeconds())*time.Second)
	asked := time.Now()
	ticker := time.NewTicker(stopPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return notClosed(id, ctx.Err())
		case <-ticker.C:
			state, err := l.managedState(ctx, id)
			if err != nil || state == StateOff {
				return err
			}
			if state == StateRunning && time.Since(asked) >= stopRetry {
				if _, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN); err != nil {
					return err
				}
				asked = time.Now()
			}
		}
	}
}

// managedResources asks osixia-atoll-agent what the islet id uses and is given.
func (l *Libvirt) managedResources(ctx context.Context, id string) (*agentv1.ManagedIsletResources, error) {
	r, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_RESOURCES)
	if err != nil {
		return nil, err
	}
	if r.GetManagedIsletResources() == nil {
		return nil, errors.New("Ce que cet îlot utilise est indisponible.")
	}
	return r.GetManagedIsletResources(), nil
}

// managedUse is what a managed islet uses, its CPU share measured here
// between two readings of the same run.
func (l *Libvirt) managedUse(ctx context.Context, id string) (Resources, error) {
	var result Resources
	r, err := l.managedResources(ctx, id)
	if err != nil {
		return result, nil
	}
	if r.DiskKnown {
		disk := r.DiskBytes
		result.DiskBytes = &disk
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.Off {
		memory, cpu := uint64(0), float64(0)
		result.MemoryBytes, result.CPUPercent = &memory, &cpu
		delete(l.cpuSamples, id)
		return result, nil
	}
	if r.MemoryKnown {
		memory := r.MemoryBytes
		result.MemoryBytes = &memory
	}
	if r.CpuKnown && r.Cpus > 0 && r.Run != "" {
		current := cpuSample{at: time.Now(), total: r.CpuTime, domainID: r.Run, cpus: uint64(r.Cpus)}
		result.CPUPercent = cpuPercent(l.cpuSamples[id], current)
		if l.cpuSamples == nil {
			l.cpuSamples = map[string]cpuSample{}
		}
		l.cpuSamples[id] = current
	} else {
		delete(l.cpuSamples, id)
	}
	return result, nil
}

// notClosed is why a close ended without the islet off: in time, it may be
// forced (ErrNotClosed); not once its wait is given up.
func notClosed(id string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s ne s’est pas fermé : %w.", name(id), ErrNotClosed)
	}
	return agentipc.Shown(fmt.Sprintf("%s ne s’est pas fermé. Réessayez.", name(id)), err)
}
