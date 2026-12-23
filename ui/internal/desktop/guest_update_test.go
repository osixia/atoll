package desktop

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/gatewayclient"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

type updateProbe struct {
	mu                     sync.Mutex
	calls, concurrent, max int
	first                  chan struct{}
	release                chan struct{}
	observed               chan string
}

func (p *updateProbe) Call(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.concurrent++
	if p.concurrent > p.max {
		p.max = p.concurrent
	}
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.concurrent--; p.mu.Unlock() }()
	if call == 1 {
		close(p.first)
		select {
		case <-p.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	p.observed <- r.GuestUpdate.Destination
	return &agentv1.Response{}, nil // no package needed, nothing opens a guest port
}
func TestGuestUpdatesSerializeAndKeepEarlyHealthConfirmation(t *testing.T) {
	probe := &updateProbe{first: make(chan struct{}), release: make(chan struct{}), observed: make(chan string, 8)}
	a := &App{Agent: &agentclient.Client{IPC: probe}, Gateway: &gatewayclient.Client{}}
	capability := func(pending bool) *updatev1.Capability {
		return &updatev1.Capability{System: "linux", Architecture: "amd64", Sequence: 1, Sha256: bytes.Repeat([]byte{1}, 32), UpdaterProtocol: 1, HealthPending: pending}
	}
	a.guestUpdateCapability(&gatewayv1.UpdateCapability{InstanceId: "debian", Capability: capability(true)})
	select {
	case <-probe.first:
	case <-time.After(time.Second):
		t.Fatal("first check did not start")
	}
	// Both events arrive before the first call returns. The same digest's
	// transition pending -> healthy must survive queueing and rate limiting.
	a.guestUpdateCapability(&gatewayv1.UpdateCapability{InstanceId: "debian", Capability: capability(false)})
	a.guestUpdateCapability(&gatewayv1.UpdateCapability{InstanceId: "internet", Capability: capability(false)})
	probe.mu.Lock()
	calls := probe.calls
	probe.mu.Unlock()
	if calls != 1 {
		t.Fatal("checks ran in parallel")
	}
	close(probe.release)
	counts := map[string]int{}
	for i := 0; i < 3; i++ {
		select {
		case id := <-probe.observed:
			counts[id]++
		case <-time.After(time.Second):
			t.Fatal("queued confirmation or destination lost")
		}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		a.guestUpdate.mu.Lock()
		running := a.guestUpdate.running
		status := a.guestUpdate.status["debian"]
		a.guestUpdate.mu.Unlock()
		if !running {
			if status.Message != "" {
				t.Fatal("healthy guest agent still shown as pending")
			}
			if counts["debian"] != 2 || counts["internet"] != 1 {
				t.Fatal("unexpected checks", counts)
			}
			probe.mu.Lock()
			defer probe.mu.Unlock()
			if probe.max != 1 {
				t.Fatal("parallel checks")
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("queue did not settle")
}

func TestGuestServicesFollowConnectionAndVersion(t *testing.T) {
	a := &App{instances: map[string]bool{}}
	sum := bytes.Repeat([]byte{1}, 32)
	a.guestUpdate.init()
	a.guestUpdate.capabilities["internet"] = &updatev1.Capability{Sha256: sum}
	a.guestServiceVersion("internet", sum, "0.1.0")
	if got := a.guestServices(); len(got) != 0 {
		t.Fatal("version of an islet not connected", got)
	}
	a.instance("internet", true)
	if got, ok := a.guestServices()["internet"]; !ok || got != "" {
		t.Fatal("connected service before osixia-atoll-agent told its version", got, ok)
	}
	a.guestServiceVersion("internet", sum, "0.1.0")
	if got := a.guestServices()["internet"]; got != "0.1.0" {
		t.Fatal("version", got)
	}
	// The answer about a service that has since changed is left out.
	a.guestServiceVersion("internet", make([]byte, 32), "0.0.9")
	if got := a.guestServices()["internet"]; got != "0.1.0" {
		t.Fatal("version of another service", got)
	}
	// Another service may come back: its version is asked again.
	a.instance("internet", true)
	if got := a.guestServices()["internet"]; got != "" {
		t.Fatal("version kept across reconnection", got)
	}
	a.guestServiceVersion("internet", sum, "0.1.0")
	a.instance("internet", false)
	if got := a.guestServices(); len(got) != 0 {
		t.Fatal("service of an islet disconnected", got)
	}
}

type refusedUpdate struct{ calls chan agentv1.Action }

func (p refusedUpdate) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	p.calls <- r.Action
	switch r.Action {
	case agentv1.Action_ACTION_PREPARE_GUEST_UPDATE:
		return &agentv1.Response{GuestUpdateTicket: make([]byte, 32)}, nil
	case agentv1.Action_ACTION_RUN_GUEST_UPDATE:
		return nil, &agentipc.Error{Message: "Mise à jour refusée."}
	}
	return &agentv1.Response{}, nil
}

func TestGuestUpdateRefusalAcrossReconnect(t *testing.T) {
	probe := refusedUpdate{make(chan agentv1.Action, 12)}
	a := &App{instances: map[string]bool{}, Agent: &agentclient.Client{IPC: probe}, Gateway: &gatewayclient.Client{}}
	const id = "internet"
	event := &gatewayv1.UpdateCapability{InstanceId: id, Capability: &updatev1.Capability{
		System: "linux", Architecture: "amd64", Sequence: 1, Sha256: bytes.Repeat([]byte{1}, 32), UpdaterProtocol: 1,
	}}
	wait := func() {
		t.Helper()
		for _, action := range []agentv1.Action{agentv1.Action_ACTION_PREPARE_GUEST_UPDATE, agentv1.Action_ACTION_RUN_GUEST_UPDATE, agentv1.Action_ACTION_DROP_GUEST_UPDATE} {
			select {
			case got := <-probe.calls:
				if got != action {
					t.Fatal(got)
				}
			case <-time.After(time.Second):
				t.Fatal("missing call", action)
			}
		}
		deadline := time.Now().Add(time.Second)
		for {
			a.guestUpdate.mu.Lock()
			busy := a.guestUpdate.running
			a.guestUpdate.mu.Unlock()
			if !busy {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("file channel not released")
			}
			time.Sleep(time.Millisecond)
		}
		if s := a.guestUpdateSnapshot()[id]; !s.Retry || s.Busy || s.Message != "Mise à jour refusée." {
			t.Fatal(s)
		}
	}
	a.instance(id, true)
	a.guestUpdateCapability(event)
	wait()
	a.instance(id, false)
	a.instance(id, true)
	a.guestUpdate.mu.Lock()
	delete(a.guestUpdate.last, id)
	a.guestUpdate.mu.Unlock()
	a.guestUpdateCapability(event)
	a.guestUpdate.mu.Lock()
	running := a.guestUpdate.running
	a.guestUpdate.mu.Unlock()
	if running || len(probe.calls) != 0 {
		t.Fatal("reconnection retried refused update")
	}
	if err := NewAPI(a).RetryGuestUpdate(id); err != nil {
		t.Fatal(err)
	}
	wait()
	event.Capability.Sha256[0]++
	a.guestUpdateCapability(event)
	wait()
}

type incompatibleUpdate struct{ calls chan agentv1.Action }

func (p incompatibleUpdate) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	p.calls <- r.Action
	return nil, &agentipc.Error{Message: "Service trop ancien.", Code: agentv1.ErrorCode_ERROR_CODE_UPDATER_INCOMPATIBLE}
}

// Another update mechanism is told in the words of osixia-atoll-agent, with
// nothing to try again, and nothing is run.
func TestGuestUpdateOfAnotherMechanismIsNotRetried(t *testing.T) {
	probe := incompatibleUpdate{make(chan agentv1.Action, 8)}
	a := &App{instances: map[string]bool{}, Agent: &agentclient.Client{IPC: probe}, Gateway: &gatewayclient.Client{}}
	const id = "internet"
	event := &gatewayv1.UpdateCapability{InstanceId: id, Capability: &updatev1.Capability{
		System: "linux", Architecture: "amd64", Sequence: 1, Sha256: bytes.Repeat([]byte{1}, 32), UpdaterProtocol: 2,
	}}
	a.instance(id, true)
	a.guestUpdateCapability(event)
	deadline := time.Now().Add(time.Second)
	for {
		a.guestUpdate.mu.Lock()
		running := a.guestUpdate.running
		a.guestUpdate.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("did not settle")
		}
		time.Sleep(time.Millisecond)
	}
	if s := a.guestUpdateSnapshot()[id]; s.Message != "Service trop ancien." || s.Retry || s.Busy {
		t.Fatal(s)
	}
	a.guestUpdateCapability(event)
	if len(probe.calls) != 1 || <-probe.calls != agentv1.Action_ACTION_PREPARE_GUEST_UPDATE {
		t.Fatal("asked again, or more than prepared")
	}
}
