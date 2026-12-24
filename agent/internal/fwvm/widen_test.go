package fwvm

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"google.golang.org/protobuf/proto"
)

func widenBase() *fwvmv1.Plan {
	return &fwvmv1.Plan{TunnelServers: []*fwvmv1.Server{{Endpoint: "198.51.100.7:51820", Source: "10.203.255.2"}}, Resolvers: []string{"192.0.2.53"}, Environments: []*fwvmv1.Environment{
		{Index: 0, Shut: []string{"10.9.0.0/24"}, Dns: []*fwvmv1.DnsRoute{{Domain: ".", Server: "10.9.0.1", Shut: true, Source: "10.203.254.16"}}},
		{Index: 1, Required: true, Closed: true, Shut: []string{"10.8.0.0/24"}, Direct: []string{"192.0.2.123:123"}},
	}}
}

// What only adds to a plan needs no cut; whatever takes something away, or
// sends names elsewhere, does.
func TestWidens(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*fwvmv1.Plan)
		want bool
	}{
		"the same":          {func(*fwvmv1.Plan) {}, true},
		"a tunnel comes up": {func(p *fwvmv1.Plan) { e := p.Environments[0]; e.Open, e.Shut, e.Dns[0].Shut = e.Shut, nil, false }, true},
		"a required one opens": {func(p *fwvmv1.Plan) {
			p.Environments[1].Closed = false
			p.Environments[1].Open = []string{"10.8.0.0/24"}
		}, true},
		"another server": {func(p *fwvmv1.Plan) {
			p.TunnelServers = append(p.TunnelServers, &fwvmv1.Server{Endpoint: "198.51.100.8:51820", Source: "10.203.255.2"})
		}, true},
		"at the office":              {func(p *fwvmv1.Plan) { p.Environments[0].Internal = []string{"10.9.0.0/24"} }, true},
		"the local network":          {func(p *fwvmv1.Plan) { p.Environments[0].Local = true }, true},
		"closed":                     {func(p *fwvmv1.Plan) { p.Closed = true }, false},
		"an islet closes":            {func(p *fwvmv1.Plan) { p.Environments[0].Closed = true }, false},
		"within its tunnels":         {func(p *fwvmv1.Plan) { p.Environments[0].Required = true }, false},
		"a destination shut":         {func(p *fwvmv1.Plan) { p.Environments[0].Shut = append(p.Environments[0].Shut, "10.7.0.0/24") }, false},
		"another source of a server": {func(p *fwvmv1.Plan) { p.TunnelServers[0].Source = "10.203.255.16" }, false},
		"a server gone":              {func(p *fwvmv1.Plan) { p.TunnelServers = nil }, false},
		"other resolvers":            {func(p *fwvmv1.Plan) { p.Resolvers = []string{"192.0.2.54"} }, false},
		"a route added": {func(p *fwvmv1.Plan) {
			p.Environments[0].Dns = append(p.Environments[0].Dns, &fwvmv1.DnsRoute{Domain: "corp.example", Server: "10.9.0.1", Source: "10.203.254.16"})
		}, false},
		"another source":    {func(p *fwvmv1.Plan) { p.Environments[0].Dns[0].Source = "10.203.254.17" }, false},
		"an exception gone": {func(p *fwvmv1.Plan) { p.Environments[1].Direct = nil }, false},
		"an islet gone":     {func(p *fwvmv1.Plan) { p.Environments = p.Environments[:1] }, false},
	} {
		next := proto.Clone(widenBase()).(*fwvmv1.Plan)
		c.edit(next)
		if got := Widens(widenBase(), next); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	local := widenBase()
	local.Environments[0].Local = true
	if Widens(local, widenBase()) {
		t.Error("the local network taken away needs no cut")
	}
	open := widenBase()
	open.Environments[0].Open, open.Environments[0].Shut, open.Environments[0].Dns[0].Shut = []string{"10.9.0.0/24"}, nil, false
	if Widens(open, widenBase()) {
		t.Error("a tunnel going down needs no cut")
	}
	if !Widens(&fwvmv1.Plan{Closed: true}, widenBase()) {
		t.Error("opening a closed plan cuts")
	}
}

// The host cuts the paths of the VM for a plan that takes something away,
// never for one that only adds, the VM confirming it either way.
func TestApplyCutsOnlyToTakeAway(t *testing.T) {
	m, vm, states := newControlManager(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	apply := func(p *fwvmv1.Plan) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- m.Apply(ctx, p) }()
		sent := readControlPlan(t, vm)
		if err := m.record(m.port, &fwvmv1.Status{Generation: sent.Generation}); err != nil {
			t.Fatal(err)
		}
		result(t, done, false)
	}
	cuts := func() int {
		states.mu.Lock()
		defer states.mu.Unlock()
		return states.opened
	}
	apply(widenBase())
	first := cuts()
	// A tunnel comes up: no cut, the paths stay up.
	up := proto.Clone(widenBase()).(*fwvmv1.Plan)
	up.Environments[0].Open, up.Environments[0].Shut, up.Environments[0].Dns[0].Shut = []string{"10.9.0.0/24"}, nil, false
	apply(up)
	if cuts() != first {
		t.Fatal("a plan that only adds cut the paths")
	}
	// It goes down again: cut, then reopened once confirmed.
	apply(widenBase())
	if cuts() != first+len(paths) {
		t.Fatalf("a plan that takes away reopened %d paths", cuts()-first)
	}
}

func onSitePlan(ms uint32) *fwvmv1.Plan {
	p := widenBase()
	p.Presence, p.PresenceMs, p.Environments[0].Internal = 1, ms, []string{"10.20.0.0/16"}
	return p
}

// confirm answers the next plan the VM gets as applied.
func confirm(t *testing.T, m *Manager, vm net.Conn) *fwvmv1.Plan {
	t.Helper()
	p := readControlPlan(t, vm)
	if err := m.record(m.port, &fwvmv1.Status{Generation: p.Generation}); err != nil {
		t.Fatal(err)
	}
	return p
}

// A presence withdrawn cuts the paths at once, while an Apply holds the
// control lock, waiting for the VM; its plan never opens them again, a plan
// without it does, on the same VM.
func TestWithdrawCutsDuringApply(t *testing.T) {
	for name, next := range map[string]*fwvmv1.Plan{"widening": func() *fwvmv1.Plan {
		p := onSitePlan(60000)
		p.Environments[0].Local = true
		return p
	}(), "narrowing": func() *fwvmv1.Plan {
		p := onSitePlan(60000)
		p.Resolvers = nil
		return p
	}()} {
		t.Run(name, func(t *testing.T) {
			m, vm, states := newControlManager(t)
			ctx := context.Background()
			done := make(chan error, 1)
			go func() { done <- m.Apply(ctx, onSitePlan(60000)) }()
			confirm(t, m, vm)
			result(t, done, false)
			go func() { done <- m.Apply(ctx, next) }()
			sent := readControlPlan(t, vm)
			if err := m.Withdraw(2); err != nil {
				t.Fatal(err)
			}
			states.closed(t)
			if err := m.record(m.port, &fwvmv1.Status{Generation: sent.Generation}); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, ErrWithdrawn) {
				t.Fatalf("plan of a presence withdrawn: %v", err)
			}
			if err := m.Apply(ctx, onSitePlan(60000)); !errors.Is(err, ErrWithdrawn) {
				t.Fatalf("again: %v", err)
			}
			states.closed(t)
			go func() { done <- m.Apply(ctx, widenBase()) }()
			confirm(t, m, vm)
			result(t, done, false)
			states.mu.Lock()
			opened := states.up[Uplink]
			states.mu.Unlock()
			if !opened {
				t.Fatal("not opened again without the presence")
			}
			// Nothing rests on a presence: nothing to cut.
			if err := m.Withdraw(3); err != nil {
				t.Fatal(err)
			}
			states.mu.Lock()
			defer states.mu.Unlock()
			if !states.up[Uplink] {
				t.Fatal("cut without direct access")
			}
		})
	}
}

// Proved again, the presence is given again to the VM, the paths untouched;
// without a new proof, the same plan sends nothing.
func TestPresenceProvedAgain(t *testing.T) {
	m, vm, states := newControlManager(t)
	ctx := context.Background()
	done := make(chan error, 1)
	go func() { done <- m.Apply(ctx, onSitePlan(30000)) }()
	first := confirm(t, m, vm)
	result(t, done, false)
	if first.PresenceMs == 0 || first.PresenceMs > 30000 {
		t.Fatalf("%d ms", first.PresenceMs)
	}
	opened := states.opened
	// net.Pipe has no buffer: a message nobody reads would block.
	if err := m.Apply(ctx, onSitePlan(29000)); err != nil {
		t.Fatal(err)
	}
	go func() { done <- m.Apply(ctx, onSitePlan(80000)) }()
	again := readControlPlan(t, vm)
	result(t, done, false)
	if again.Generation != first.Generation || again.PresenceMs < 60000 || states.opened != opened {
		t.Fatalf("generation %d then %d, %d ms, %d openings", first.Generation, again.Generation, again.PresenceMs, states.opened-opened)
	}
}
