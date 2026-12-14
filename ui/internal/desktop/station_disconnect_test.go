package desktop

import (
	"context"
	"errors"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/settings"
	"github.com/osixia/atoll/ui/internal/station"
)

type interruptedService struct {
	up       bool
	released chan uint64
}

func (s *interruptedService) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	if !s.up {
		return nil, errors.New("interrupted")
	}
	if r.Action == agentv1.Action_ACTION_SPACE_RELEASED {
		s.released <- r.SpaceReleasedLock
	}
	return &agentv1.Response{Instance: 2, StationLock: &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_LOCKED, Revision: 1}}, nil
}

func TestRestoredLockGetsReleaseEvenWithSameRevision(t *testing.T) {
	s := &interruptedService{up: true, released: make(chan uint64, 1)}
	a := &App{Agent: &agentclient.Client{IPC: s}}
	a.spaceDoor = spaceDoor{shut: true, told: 1, agent: 1}
	if err := a.Agent.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.followSpace()
	select {
	case revision := <-s.released:
		if revision != 1 {
			t.Fatalf("released revision %d", revision)
		}
	case <-time.After(time.Second):
		t.Fatal("new agent left waiting for release")
	}
}

func TestDisconnectedAgentCannotResumeLockedIslet(t *testing.T) {
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Settings = newRadios()
	s := &interruptedService{up: true}
	a.ctx = t.Context()
	a.Agent = &agentclient.Client{IPC: s}
	if err := a.Agent.Wait(a.ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.Environments.Prepare(a.ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := a.Environments.Lock(a.ctx); err != nil {
		t.Fatal(err)
	}
	a.lockPhase = station.PhaseLocked
	s.up = false
	if err := a.Agent.Wait(a.ctx); err == nil {
		t.Fatal("missing connection error")
	}
	if a.followLock() || !a.Environments.Locked() || state(a, "debian").State != environments.StatePaused {
		t.Fatal("losing the agent must leave the islet paused")
	}
}
