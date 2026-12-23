package fwvm

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/frame"
)

type pathStates struct {
	mu     sync.Mutex
	up     map[string]bool
	opened int
}

func newControlManager(t *testing.T) (*Manager, net.Conn, *pathStates) {
	t.Helper()
	host, vm := net.Pipe()
	t.Cleanup(func() { host.Close(); vm.Close() })
	states := &pathStates{up: map[string]bool{ClearTap: true, EncryptedTap: true, Uplink: true}}
	m := &Manager{port: host, SetLink: func(_ context.Context, name string, up bool) error {
		states.mu.Lock()
		defer states.mu.Unlock()
		states.up[name] = up
		if up {
			states.opened++
		}
		return nil
	}}
	return m, vm, states
}

func (s *pathStates) closed(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range paths {
		if s.up[name] {
			t.Fatalf("host path %s still up", name)
		}
	}
}

func readControlPlan(t *testing.T, vm net.Conn) *fwvmv1.Plan {
	t.Helper()
	_ = vm.SetReadDeadline(time.Now().Add(time.Second))
	var message fwvmv1.HostMessage
	if err := frame.Read(vm, &message, MaxFrame, nil); err != nil {
		t.Fatal(err)
	}
	if message.GetPlan() == nil {
		t.Fatal("no plan")
	}
	return message.GetPlan()
}

func result(t *testing.T, done <-chan error, wantError bool) {
	t.Helper()
	select {
	case err := <-done:
		if (err != nil) != wantError {
			t.Fatalf("result %v, want error=%v", err, wantError)
		}
	case <-time.After(time.Second):
		t.Fatal("control operation did not end")
	}
}

func TestApplyWaitsForExactConfirmation(t *testing.T) {
	m, vm, states := newControlManager(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Apply(ctx, &fwvmv1.Plan{Resolvers: []string{"192.0.2.53"}}) }()
	p := readControlPlan(t, vm)
	states.closed(t)
	if err := m.record(m.port, &fwvmv1.Status{Generation: p.Generation - 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		t.Fatalf("old acknowledgement completed apply: %v", err)
	default:
	}
	if err := m.record(m.port, &fwvmv1.Status{Generation: p.Generation}); err != nil {
		t.Fatal(err)
	}
	result(t, done, false)
	if !m.Applied() {
		t.Fatal("confirmed plan not ready")
	}
	states.mu.Lock()
	opened := states.opened
	states.mu.Unlock()
	if opened != len(paths) {
		t.Fatal("paths did not reopen")
	}
	// No replay, new context or path churn on unchanged heartbeats/plans.
	if err := m.Apply(ctx, &fwvmv1.Plan{Resolvers: []string{"192.0.2.53"}}); err != nil {
		t.Fatal(err)
	}
	states.mu.Lock()
	defer states.mu.Unlock()
	if states.opened != opened {
		t.Fatal("unchanged plan reopened paths again")
	}
}

func TestMissingConfirmationAndLateACKStayClosed(t *testing.T) {
	m, vm, states := newControlManager(t)
	old := m.port
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Apply(ctx, &fwvmv1.Plan{Resolvers: []string{"192.0.2.53"}}) }()
	p := readControlPlan(t, vm)
	// A live stream of earlier states is not an acknowledgement.
	for range 5 {
		if err := m.record(old, &fwvmv1.Status{Generation: 0}); err != nil {
			t.Fatal(err)
		}
	}
	result(t, done, true)
	states.closed(t)
	if err := m.record(old, &fwvmv1.Status{Generation: p.Generation}); err == nil {
		t.Fatal("late ack accepted")
	}
	if m.port != nil || !m.plan.Closed || m.Applied() {
		t.Fatal("failed opening survived")
	}
	states.mu.Lock()
	defer states.mu.Unlock()
	if states.opened != 0 {
		t.Fatal("unconfirmed paths were opened")
	}
}

func TestReconnectResetsConfirmations(t *testing.T) {
	m, vm, states := newControlManager(t)
	old := m.port
	m.plan = &fwvmv1.Plan{Generation: 4}
	m.applied = 4
	m.blocked = true
	states.mu.Lock()
	for _, name := range paths {
		states.up[name] = false
	}
	states.mu.Unlock()
	newHost, newVM := net.Pipe()
	defer newHost.Close()
	defer newVM.Close()
	done := make(chan error, 1)
	go func() { done <- m.bind(context.Background(), newHost) }()
	var clock fwvmv1.HostMessage
	if err := frame.Read(newVM, &clock, MaxFrame, nil); err != nil || !sysvm.ValidClock(clock.GetClock()) {
		t.Fatalf("no time first: %v, %v", &clock, err)
	}
	p := readControlPlan(t, newVM)
	result(t, done, false)
	if m.Applied() {
		t.Fatal("old confirmation survived reconnect")
	}
	if err := m.record(old, &fwvmv1.Status{Generation: p.Generation}); err == nil {
		t.Fatal("old connection accepted")
	}
	if err := m.record(newHost, &fwvmv1.Status{Generation: p.Generation - 1}); err != nil {
		t.Fatal(err)
	}
	if m.Applied() {
		t.Fatal("old generation confirmed new connection")
	}
	if err := m.record(newHost, &fwvmv1.Status{Generation: p.Generation + 1}); err == nil {
		t.Fatal("unsent future generation accepted")
	}
	states.closed(t)
	if err := m.record(newHost, &fwvmv1.Status{Generation: p.Generation}); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(context.Background(), &fwvmv1.Plan{}); err != nil {
		t.Fatal(err)
	}
	_ = vm.Close()
}

func TestFailedPlanAndPartialOpeningStayClosed(t *testing.T) {
	for _, failedPlan := range []bool{true, false} {
		t.Run(map[bool]string{true: "plan", false: "host opening"}[failedPlan], func(t *testing.T) {
			m, vm, states := newControlManager(t)
			setLink := m.SetLink
			m.SetLink = func(ctx context.Context, name string, up bool) error {
				if !failedPlan && up && name == EncryptedTap {
					return errors.New("link up failed")
				}
				return setLink(ctx, name, up)
			}
			done := make(chan error, 1)
			go func() { done <- m.Apply(context.Background(), &fwvmv1.Plan{}) }()
			p := readControlPlan(t, vm)
			if err := m.record(m.port, &fwvmv1.Status{Generation: p.Generation, Failed: failedPlan}); err != nil {
				t.Fatal(err)
			}
			result(t, done, true)
			states.closed(t)
			if !m.plan.Closed || m.port != nil {
				t.Fatal("failed opening remains pending")
			}
		})
	}
}

func TestHostCutFallsBackToDestroy(t *testing.T) {
	for _, destroyFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "stopped", true: "double failure"}[destroyFails], func(t *testing.T) {
			m, _, _ := newControlManager(t)
			m.SetLink = func(context.Context, string, bool) error { return errors.New("host link failed") }
			stops := 0
			m.Virsh = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				if args[0] != "destroy" {
					t.Fatal(args)
				}
				stops++
				if destroyFails {
					return nil, errors.New("libvirt failed")
				}
				return nil, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := m.Block(ctx)
			if errors.Is(err, ErrIsolation) != destroyFails || stops != 1 {
				t.Fatalf("isolation %v, stops %d", err, stops)
			}
			if m.port != nil || !m.plan.Closed {
				t.Fatal("pending opening retained")
			}
		})
	}
}

func TestAbsentVMOnlyAllowsHostClosure(t *testing.T) {
	m := &Manager{SetLink: func(context.Context, string, bool) error { return nil }}
	if err := m.Apply(context.Background(), &fwvmv1.Plan{Closed: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(context.Background(), &fwvmv1.Plan{}); err == nil {
		t.Fatal("opening without VM succeeded")
	}
	if !m.plan.Closed || !m.blocked {
		t.Fatal("host quarantine lost")
	}
}

func TestLinksNeverReopenBeforeConfirmation(t *testing.T) {
	m, _, states := newControlManager(t)
	m.Config.Environments = []int{0, 1}
	m.Command = func(context.Context, string, ...string) error { return nil }
	m.Sysctl = func(string, string) error { return nil }
	if err := m.Links(context.Background()); err != nil {
		t.Fatal(err)
	}
	states.closed(t)
	states.mu.Lock()
	defer states.mu.Unlock()
	for _, name := range paths {
		if states.up[name] {
			t.Fatal("restart reopened path", name)
		}
	}
}
