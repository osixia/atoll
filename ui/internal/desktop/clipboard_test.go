package desktop

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/gatewayclient"
)

type clipboardRefusalProbe struct{ calls int }

func (p *clipboardRefusalProbe) Call(context.Context, *agentv1.Request) (*agentv1.Response, error) {
	p.calls++
	return &agentv1.Response{}, nil
}

type clipboardPositionProbe struct {
	a           *App
	t           *testing.T
	fail        bool
	failPrepare bool
	unplug      bool
	dropped     bool
	prepared    chan struct{}
	delivered   bool
}

func (p *clipboardPositionProbe) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	switch r.Action {
	case agentv1.Action_ACTION_PREPARE_CLIPBOARD:
		if p.a.clipboardActivity("debian") != "copy" || p.a.clipboardActivity("internet") != "paste" || p.a.clipboardActivity("ubuntu") != "" {
			p.t.Fatal("transfer activities not scoped to sender and receiver")
		}
		if p.failPrepare {
			return nil, errors.New("capture refused")
		}
		if p.prepared != nil {
			close(p.prepared)
		}
		return &agentv1.Response{ClipboardTicket: make([]byte, 32)}, nil
	case agentv1.Action_ACTION_SEND_CLIPBOARD:
		p.delivered = true
		if p.a.output != "left" {
			p.t.Fatalf("moved to %q before receiver acknowledged", p.a.output)
		}
		if p.unplug {
			p.a.screens = []bar.Screen{{Name: "left", Primary: true}}
		}
		if p.fail {
			return nil, errors.New("receiver refused")
		}
	case agentv1.Action_ACTION_DROP_CLIPBOARD:
		p.dropped = true
	}
	return &agentv1.Response{}, nil
}

func TestClipboardResultStaysAtSource(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		fail, unplug, failPrepare bool
		want                      string
	}{
		{"success stays at source", false, false, false, "left"},
		{"failure stays at source", true, false, false, "left"},
		{"capture failure clears activities", true, false, true, "left"},
		{"unplugged receiver falls back to source", false, true, false, "left"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m := &environments.Manager{Engine: &environments.Simulated{}, Group: func(string) string { return "" }}
			if err := m.SetLayout(ctx, environments.Layout{"debian": {"left"}, "internet": {"right"}}); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"debian", "internet"} {
				if err := m.Prepare(ctx, id); err != nil {
					t.Fatal(err)
				}
				if err := m.Show(ctx, id); err != nil {
					t.Fatal(err)
				}
			}
			a := &App{Gateway: &gatewayclient.Client{}, Environments: m, output: "left", visible: true, view: ViewMini, device: DeviceClipboard,
				screens: []bar.Screen{{Name: "left", Primary: true}, {Name: "right"}}}
			probe := &clipboardPositionProbe{a: a, t: t, fail: tc.fail, unplug: tc.unplug, failPrepare: tc.failPrepare}
			a.Agent = &agentclient.Client{IPC: probe}
			err := NewAPI(a).SendClipboard("debian", "internet")
			if (err != nil) != tc.fail {
				t.Fatalf("unexpected result: %v", err)
			}
			if a.output != tc.want {
				t.Fatalf("result on %q, want %q", a.output, tc.want)
			}
			if !tc.failPrepare && !probe.dropped {
				t.Fatal("transfer ticket was not dropped")
			}
			if a.clipboardActivity("debian") != "" || a.clipboardActivity("internet") != "" {
				t.Fatal("transfer icons retained after completion or failure")
			}
		})
	}
}

func TestClipboardActivityCleanupDoesNotClearNextTransfer(t *testing.T) {
	a := &App{}
	finish, err := a.beginClipboardTransfer("debian", "internet")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.beginClipboardTransfer("internet", "ubuntu"); err == nil {
		t.Fatal("overlapping UI transfer replaced the active icons")
	}
	finish()
	next, err := a.beginClipboardTransfer("internet", "ubuntu")
	if err != nil {
		t.Fatal(err)
	}
	defer next()
	finish() // An old deferred cleanup cannot clear a later transfer.
	if a.clipboardActivity("internet") != "copy" || a.clipboardActivity("ubuntu") != "paste" {
		t.Fatal("old cleanup cleared the next transfer")
	}
}

func TestClipboardRefusesSeparatedIsletsBeforeCapture(t *testing.T) {
	for _, release := range []environments.Release{environments.ReleaseStop, environments.ReleaseStandby} {
		t.Run(string(release), func(t *testing.T) {
			engine := &environments.Simulated{}
			m := &environments.Manager{Engine: engine, Group: func(id string) string {
				if id == "internet" {
					return "2"
				}
				return "1"
			}, Release: func(string) environments.Release { return release }}
			ctx := context.Background()
			if err := m.SetLayout(ctx, environments.Layout{"debian": {"screen"}, "internet": {"screen"}}); err != nil {
				t.Fatal(err)
			}
			if err := m.Prepare(ctx, "debian"); err != nil {
				t.Fatal(err)
			}
			if err := m.Show(ctx, "debian"); err != nil {
				t.Fatal(err)
			}
			probe := &clipboardRefusalProbe{}
			a := &App{Environments: m, Agent: &agentclient.Client{IPC: probe}}
			err := NewAPI(a).SendClipboard("debian", "internet")
			if err == nil || !strings.Contains(err.Error(), "en même temps") {
				t.Fatalf("refusal: %v", err)
			}
			if probe.calls != 0 {
				t.Fatal("captured text before cohabitation check")
			}
			if err := NewAPI(a).OpenClipboardURL("debian", "internet"); err == nil || !strings.Contains(err.Error(), "en même temps") {
				t.Fatalf("URL bypassed cohabitation: %v", err)
			}
			if probe.calls != 0 {
				t.Fatal("captured URL before cohabitation check")
			}
			if got, _ := engine.State(ctx, "debian"); got != environments.StateRunning {
				t.Fatalf("source changed: %s", got)
			}
			if got, _ := engine.State(ctx, "internet"); got == environments.StateRunning {
				t.Fatal("destination opened")
			}
		})
	}
}

func TestClipboardWaitsForExplicitDestinationDisplay(t *testing.T) {
	for _, receiver := range []string{"left", "right"} {
		t.Run(receiver, func(t *testing.T) {
			ctx := context.Background()
			m := &environments.Manager{Engine: &environments.Simulated{}, Group: func(string) string { return "" }}
			if err := m.SetLayout(ctx, environments.Layout{"debian": {"left"}, "internet": {receiver}}); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"debian", "internet"} {
				if err := m.Prepare(ctx, id); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Show(ctx, "debian"); err != nil {
				t.Fatal(err)
			}
			a := &App{Gateway: &gatewayclient.Client{}, Environments: m, output: "left", visible: true, view: ViewMini, device: DeviceClipboard, screens: []bar.Screen{{Name: "left", Primary: true}, {Name: "right"}}}
			m.OnChange = a.wakeClipboard
			probe := &clipboardPositionProbe{a: a, t: t, prepared: make(chan struct{})}
			a.Agent = &agentclient.Client{IPC: probe}
			done := make(chan error, 1)
			go func() { done <- NewAPI(a).SendClipboard("debian", "internet") }()
			select {
			case <-probe.prepared:
			case <-time.After(time.Second):
				t.Fatal("source was not captured")
			}
			if e, shown := m.ShownOn(receiver); shown && e.ID == "internet" {
				t.Fatal("destination was displayed automatically")
			}
			select {
			case err := <-done:
				t.Fatalf("send completed without displaying destination: %v", err)
			default:
			}
			if err := m.Show(ctx, "internet"); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("display did not wake the send")
			}
			if !probe.dropped || a.output != "left" {
				t.Fatal("ticket retained or confirmation moved")
			}
		})
	}
}

func TestClipboardWaitingHonoursCancellation(t *testing.T) {
	a := &App{Environments: &environments.Manager{Engine: &environments.Simulated{}}}
	finish, err := a.beginClipboardTransfer("debian", "internet")
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.waitClipboardDestination(ctx, "internet"); err == nil || !strings.Contains(err.Error(), "nouvelle copie") {
		t.Fatalf("missing expiry guidance: %v", err)
	}
}

func TestClipboardExpiryDropsCapturedTicketWithoutSending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := &environments.Manager{Engine: &environments.Simulated{}, Group: func(string) string { return "" }}
	if err := m.SetLayout(ctx, environments.Layout{"debian": {"left"}, "internet": {"right"}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"debian", "internet"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Show(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	a := &App{ctx: ctx, Environments: m, output: "left", visible: true, view: ViewMini, device: DeviceClipboard, screens: []bar.Screen{{Name: "left", Primary: true}, {Name: "right"}}}
	probe := &clipboardPositionProbe{a: a, t: t, prepared: make(chan struct{})}
	a.Agent = &agentclient.Client{IPC: probe}
	done := make(chan error, 1)
	go func() { done <- NewAPI(a).SendClipboard("debian", "internet") }()
	select {
	case <-probe.prepared:
	case <-time.After(time.Second):
		t.Fatal("capture did not finish")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "nouvelle copie") {
			t.Fatalf("missing expiry guidance: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled wait did not finish")
	}
	if !probe.dropped || probe.delivered || a.clipboardTransfer != nil {
		t.Fatal("expired capture was retained or delivered")
	}
}
