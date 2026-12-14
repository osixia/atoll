package desktop

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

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
