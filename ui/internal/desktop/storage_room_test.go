package desktop

import (
	"context"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

func TestNewlyPaused(t *testing.T) {
	if got := newlyPaused([]string{"a"}, []string{"a", "b"}); !slices.Equal(got, []string{"b"}) {
		t.Fatal(got)
	}
	if got := newlyPaused([]string{"a", "b"}, []string{"a"}); len(got) != 0 {
		t.Fatal(got)
	}
}

// An update that waited for room is looked at again once one fits, once.
func TestUpdateWaitsForRoom(t *testing.T) {
	ipc := &roomStateIPC{}
	a := &App{Agent: &agentclient.Client{IPC: ipc}}
	a.isletUpdates.wake = make(chan struct{}, 1)
	woken := func(waits bool) bool {
		ipc.waits = waits
		if err := a.Agent.RemoveIslet(t.Context(), "islet-00000001"); err != nil {
			t.Fatal(err)
		}
		a.followRoom()
		select {
		case <-a.isletUpdates.wake:
			return true
		default:
			return false
		}
	}
	for i, step := range []struct{ waits, woken bool }{{false, false}, {true, false}, {true, false}, {false, true}, {false, false}} {
		if got := woken(step.waits); got != step.woken {
			t.Fatalf("step %d: woken %v", i, got)
		}
	}
}

type roomStateIPC struct{ waits bool }

func (r *roomStateIPC) Call(context.Context, *agentv1.Request) (*agentv1.Response, error) {
	return &agentv1.Response{StorageRoom: &agentv1.StorageRoom{UpdateWaits: r.waits}}, nil
}
