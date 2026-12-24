package desktop

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

type lidService struct {
	up, closed bool
	revision   uint64
}

func (s *lidService) Call(context.Context, *agentv1.Request) (*agentv1.Response, error) {
	if !s.up {
		return nil, errors.New("interrupted")
	}
	s.revision++
	return &agentv1.Response{Instance: 1, Revision: s.revision, StationLock: &agentv1.StationLock{HasLid: true, LidClosed: s.closed, Phase: agentv1.StationLock_PHASE_LOCKED, Revision: 1}}, nil
}

// TestFollowLid: the lid moves without the lock changing, and an agent that
// no longer answers never leaves its screen dark.
func TestFollowLid(t *testing.T) {
	s := &lidService{up: true, closed: true}
	a := &App{Agent: &agentclient.Client{IPC: s}}
	follow := func() bool {
		_ = a.Agent.Wait(t.Context())
		a.followLid()
		return a.lidClosed.Load()
	}
	if !follow() {
		t.Fatal("closed at the start, not followed")
	}
	s.closed = false
	if follow() {
		t.Fatal("opened while locked, not followed")
	}
	s.closed = true
	if !follow() {
		t.Fatal("closed while locked, not followed")
	}
	s.up = false
	if follow() || a.Agent.StationLock().Phase != "locked" {
		t.Fatal("without agent, the lid counts as open and the lock stays")
	}
	s.up = true
	if !follow() {
		t.Fatal("the agent back, not followed")
	}
}
