package environments

import (
	"context"
	"maps"
	"sync"
	"testing"
	"time"
)

// Every listener reads everything at once when it starts listening, and
// again at each event of osixia-atoll-agent.
func TestLifecycleListenersAllResync(t *testing.T) {
	l := &Libvirt{}
	resyncs := 0
	l.OnLifecycle(context.Background(), func(string) { t.Fatal("single change") }, func() { resyncs++ })
	l.OnLifecycle(context.Background(), func(string) { t.Fatal("single change") }, func() { resyncs++ })
	if resyncs != 2 {
		t.Fatalf("resyncs at registration: %d", resyncs)
	}
	l.lifecycle.resync()
	if resyncs != 4 {
		t.Fatalf("resyncs %d", resyncs)
	}
}

type eventEngine struct {
	*groupedEngine
	mu      sync.Mutex
	changed func(string)
	resync  func()
}

func (e *eventEngine) States(ctx context.Context) (map[string]State, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	states, err := e.groupedEngine.States(ctx)
	return maps.Clone(states), err
}

func (e *eventEngine) set(id string, s State) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.states[id] = s
}

func (e *eventEngine) readCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reads
}

func (e *eventEngine) OnLifecycle(_ context.Context, changed func(string), resync func()) {
	e.changed, e.resync = changed, resync
	resync()
}

// With the events of libvirt, the states are read when a VM changes, never
// at intervals.
func TestRunReadsStatesOnlyOnEvents(t *testing.T) {
	e := &eventEngine{groupedEngine: &groupedEngine{Simulated: &Simulated{}, states: map[string]State{"debian": StateRunning}}}
	m := &Manager{Engine: e}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	waitReads := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			reads := e.readCount()
			if reads == want {
				return
			}
			if reads > want || time.Now().After(deadline) {
				t.Fatalf("reads: %d, want %d", reads, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitReads(1)
	time.Sleep(poll + 200*time.Millisecond)
	waitReads(1)
	e.set("debian", StatePaused)
	e.changed("debian")
	waitReads(2)
	if statusOf(m, "debian").State != StatePaused {
		t.Fatalf("state after the event: %+v", m.Statuses())
	}
	cancel()
	<-done
}
