package netvm

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type cableBench struct {
	mu      sync.Mutex
	plugged bool
	calls   []string
	fail    bool
	changes chan struct{}
	started chan struct{}
	stop    context.CancelFunc
	done    chan struct{}
}

func benchCables(t *testing.T, events error) *cableBench {
	ctx, cancel := context.WithCancel(context.Background())
	b := &cableBench{changes: make(chan struct{}), started: make(chan struct{}), stop: cancel, done: make(chan struct{})}
	m := &Manager{Config: Config{Name: "osixia-atoll-network", Relayed: []Relay{{Card: "eno2", MAC: "00:00:5e:00:53:01"}}},
		Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.calls = append(b.calls, strings.Join(args, " "))
			if b.fail {
				return nil, errors.New("domain is not running")
			}
			return nil, nil
		},
		Cable: func(card string) bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			return card == "eno2" && b.plugged
		},
		LinkEvents: func(context.Context) (<-chan struct{}, error) {
			if events != nil {
				return nil, events
			}
			return b.changes, nil
		}}
	go func() { m.followCables(ctx, b.started); close(b.done) }()
	t.Cleanup(func() { cancel(); <-b.done })
	return b
}

func (b *cableBench) set(plugged, fail bool) {
	b.mu.Lock()
	b.plugged, b.fail = plugged, fail
	b.mu.Unlock()
}

// wait returns the calls to libvirt once there are n of them.
func (b *cableBench) wait(t *testing.T, n int) []string {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		b.mu.Lock()
		calls := slices.Clone(b.calls)
		b.mu.Unlock()
		if len(calls) >= n {
			return calls
		}
	}
	t.Fatalf("fewer than %d calls", n)
	return nil
}

func TestCablesFollowTheCardOfTheHost(t *testing.T) {
	b := benchCables(t, nil)
	// Nothing before the VM runs.
	b.changes <- struct{}{}
	b.started <- struct{}{}
	set := "domif-setlink osixia-atoll-network at-nvr0 "
	if calls := b.wait(t, 1); calls[0] != set+"down" {
		t.Fatal(calls)
	}
	// A change of another link: nothing to give again.
	b.changes <- struct{}{}
	b.set(true, false)
	b.changes <- struct{}{}
	if calls := b.wait(t, 2); len(calls) != 2 || calls[1] != set+"up" {
		t.Fatal(calls)
	}
	// Refused, the VM stopping: given again at its next start.
	b.set(false, true)
	b.changes <- struct{}{}
	b.wait(t, 3)
	b.set(false, false)
	b.started <- struct{}{}
	if calls := b.wait(t, 4); calls[3] != set+"down" {
		t.Fatal(calls)
	}
}

func TestCablesLeftPluggedWithoutEvents(t *testing.T) {
	b := benchCables(t, errors.New("no netlink"))
	b.started <- struct{}{}
	if calls := b.wait(t, 1); calls[0] != "domif-setlink osixia-atoll-network at-nvr0 up" {
		t.Fatal(calls)
	}
}

func TestRelayedLinkStartsUnplugged(t *testing.T) {
	definition := DomainXML(Config{Name: "n", Relayed: []Relay{{Card: "eno2", MAC: "00:00:5e:00:53:01"}}})
	if !strings.Contains(definition, "<target dev='at-nvr0' managed='no'/><model type='virtio'/><link state='down'/>") {
		t.Fatal(definition)
	}
	if strings.Count(definition, "<link state=") != 1 {
		t.Fatal("links of the firewall VM and the host unplugged")
	}
}

// The kernel of the computer running the tests: the socket opens, without
// privilege, and closes with ctx.
func TestLinkEventsOpenAndClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	events, err := linkEvents(ctx)
	if err != nil {
		t.Skip(err)
	}
	cancel()
	select {
	case <-time.After(2 * time.Second):
		t.Fatal("still open")
	case _, ok := <-events:
		for ok {
			_, ok = <-events
		}
	}
}
