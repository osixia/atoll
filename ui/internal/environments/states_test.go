package environments

import (
	"context"
	"errors"
	"testing"
)

type groupedEngine struct {
	*Simulated
	states map[string]State
	err    error
	reads  int
}

func (e *groupedEngine) States(context.Context) (map[string]State, error) {
	e.reads++
	return e.states, e.err
}

func (e *groupedEngine) State(context.Context, string) (State, error) {
	panic("grouped refresh must not read individual states")
}

func TestGroupedRefreshDoesNotReuseFailedOrMissingStates(t *testing.T) {
	e := &groupedEngine{Simulated: &Simulated{}, states: map[string]State{"debian": StateRunning}}
	m := &Manager{Engine: e, shown: []string{"debian"}}
	m.refresh(context.Background(), false)
	if e.reads != 1 || statusOf(m, "debian").State != StateRunning || statusOf(m, "ubuntu").State != StateUnknown {
		t.Fatalf("initial states: %+v", m.Statuses())
	}
	e.err = errors.New("libvirt disconnected")
	m.refresh(context.Background(), false)
	if statusOf(m, "debian").State != StateUnknown || !statusOf(m, "debian").Shown {
		t.Fatal("failed reading reused a state or hid an unconfirmed stopped guest")
	}
	e.err, e.states["debian"] = nil, StateOff
	m.refresh(context.Background(), false)
	if statusOf(m, "debian").State != StateOff || statusOf(m, "debian").Shown {
		t.Fatal("guest shutdown no longer removes its display")
	}
}
