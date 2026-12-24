package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
)

// A question arriving after closure must not use the old direct DNS while
// routing commands are still running, even if the new plan fails later.
func TestDNSClosedBeforePlanChange(t *testing.T) {
	for _, outcome := range []string{"open", "closed", "invalid", "route failure", "close failure"} {
		t.Run(outcome, func(t *testing.T) {
			f := &firewall{}
			old := &fwvmv1.Plan{Environments: []*fwvmv1.Environment{{Index: 0, Required: true,
				Dns: []*fwvmv1.DnsRoute{{Domain: ".", Server: "10.9.0.53", Internal: true}}}}}
			f.plan.Store(old)
			f.dns.Open()
			route := gate.PlanRoute(f.plan.Load, 0)
			if u := route("secret.example"); u.Address != "10.9.0.53" {
				t.Fatal("old plan not active")
			}
			started, release := make(chan struct{}), make(chan struct{})
			calls := 0
			f.gate = &gate.Gate{Links: gate.Indices(1), Uplink: "at-fwu", Run: func(_ context.Context, path, input string, args ...string) (string, error) {
				calls++
				if calls == 1 {
					close(started)
					<-release
					if outcome == "close failure" {
						return "", errors.New("nft failed")
					}
				}
				if outcome == "route failure" && path == "/usr/sbin/ip" {
					return "", errors.New("ip failed")
				}
				return "", nil
			}}
			next := &fwvmv1.Plan{Generation: 2, Environments: []*fwvmv1.Environment{{Index: 0}}, Resolvers: []string{"192.0.2.53"}}
			if outcome == "closed" {
				next.Closed = true
			}
			if outcome == "invalid" {
				next.Resolvers = []string{"invalid"}
			}
			done := make(chan struct{})
			go func() { f.apply(next); close(done) }()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("plan change never started")
			}
			got := route("secret.example").Address
			close(release)
			<-done
			if got != "" {
				t.Fatalf("old DNS still authorized during plan change: %s", got)
			}
			got = route("secret.example").Address
			if outcome == "open" {
				if got != "192.0.2.53" || f.status().GetStatus().Failed {
					t.Fatal("new plan did not reopen")
				}
			} else if got != "" {
				t.Fatalf("DNS reopened after %s: %s", outcome, got)
			}
			if want := outcome != "open" && outcome != "closed"; f.status().GetStatus().Failed != want {
				t.Fatal("wrong failure status")
			}
		})
	}
}

func TestTunnelBecomesAvailableWithoutIntermediateClosure(t *testing.T) {
	former := &fwvmv1.Plan{Generation: 1, Resolvers: []string{"192.0.2.53"}, Environments: []*fwvmv1.Environment{
		{Index: 0}, {Index: 1, Shut: []string{"10.9.0.0/24"}},
	}}
	f := &firewall{}
	f.plan.Store(former)
	f.dns.Open()
	var calls []string
	f.gate = &gate.Gate{Links: gate.Indices(2), Uplink: "at-fwu", Run: func(_ context.Context, path, input string, _ ...string) (string, error) {
		calls = append(calls, path)
		if path != "/usr/sbin/nft" || strings.Contains(input, "th dport 53 drop") || f.plan.Load() == nil {
			t.Error("intermediate closure or routing change")
		}
		return "", nil
	}}
	next := &fwvmv1.Plan{Generation: 2, Resolvers: former.Resolvers, Environments: []*fwvmv1.Environment{
		{Index: 0}, {Index: 1, Open: []string{"10.9.0.0/24"}},
	}}
	f.apply(next)
	if len(calls) != 1 || f.status().GetStatus().Failed {
		t.Fatal("expected one atomic update", calls)
	}
}

// The connections tracked for the address of a link are forgotten when it
// leaves the plan, before and after its rules go, and when one enters it,
// before its rules come; a failure closes everything and is retried at
// the next plan. A plan that changes no link forgets nothing.
func TestLinksForgetTrackedConnections(t *testing.T) {
	var events []string
	failing := false
	f := &firewall{plugged: func(i int) bool { return i == 1 }}
	f.forget = func(addrs []netip.Addr) error {
		var names []string
		for _, a := range addrs {
			names = append(names, a.String())
		}
		slices.Sort(names)
		events = append(events, "forget "+strings.Join(names, ","))
		if failing {
			return errors.New("ctnetlink failed")
		}
		return nil
	}
	f.gate = &gate.Gate{Links: gate.Indices(2), Uplink: "at-fwu", Run: func(_ context.Context, path, input string, _ ...string) (string, error) {
		if path == "/usr/sbin/nft" {
			switch {
			case strings.Contains(input, "th dport 53 drop"):
				events = append(events, "close")
			case strings.Contains(input, `"at-env1"`):
				events = append(events, "open with 1")
			default:
				events = append(events, "open without 1")
			}
		}
		return "", nil
	}}
	plan := func(generation uint64, indices ...uint32) *fwvmv1.Plan {
		p := &fwvmv1.Plan{Generation: generation, Resolvers: []string{"192.0.2.53"}}
		for _, i := range indices {
			p.Environments = append(p.Environments, &fwvmv1.Environment{Index: i})
		}
		return p
	}
	step := func(p *fwvmv1.Plan, failed bool, want ...string) {
		t.Helper()
		events = nil
		f.apply(p)
		if !slices.Equal(events, want) {
			t.Fatalf("plan %d: %q, want %q", p.Generation, events, want)
		}
		if f.status().GetStatus().Failed != failed {
			t.Fatalf("plan %d: failed %v", p.Generation, !failed)
		}
	}
	step(plan(1, 0, 1), false, "close", "open with 1")
	step(plan(2, 0), false, "forget 10.203.1.2", "close", "open without 1", "forget 10.203.1.2")
	// The islet that receives the index: its link plugged again.
	// Its forgetting failing, nothing opens.
	failing = true
	step(plan(3, 0, 1), true, "forget 10.203.1.2", "close")
	failing = false
	step(plan(4, 0, 1), false, "forget 10.203.1.2", "close", "open with 1")
	step(plan(5, 0, 1), false, "open with 1")
	// A closed plan changes no link.
	step(&fwvmv1.Plan{Generation: 6, Closed: true}, false, "close", "close")
}

// Without osixia-atoll-agent, what rests on the presence closes by itself
// once it no longer counts; given again in time, it stays, nothing applied
// again, and given again later, it opens again.
func TestDirectAccessExpires(t *testing.T) {
	var mu sync.Mutex
	rules, writes := "", 0
	f := &firewall{gate: &gate.Gate{Links: gate.Indices(1), Uplink: "at-fwu", Run: func(_ context.Context, path, input string, _ ...string) (string, error) {
		if path == "/usr/sbin/nft" {
			mu.Lock()
			rules, writes = input, writes+1
			mu.Unlock()
		}
		return "", nil
	}}}
	open := func() (bool, int) {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(rules, "ip daddr 10.20.0.0/16 accept"), writes
	}
	plan := func(ms uint32) *fwvmv1.Plan {
		return &fwvmv1.Plan{Generation: 3, Presence: 1, PresenceMs: ms, Resolvers: []string{"192.0.2.53"}, Environments: []*fwvmv1.Environment{
			{Index: 0, Internal: []string{"10.20.0.0/16"}, Dns: []*fwvmv1.DnsRoute{{Domain: ".", Server: "10.20.0.53", Internal: true}}}}}
	}
	expired := func() {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			// status waits for the change in progress.
			s := f.status().GetStatus()
			if up, _ := open(); !up && f.plan.Load() != nil {
				if s.Generation != 3 || s.Failed || gate.PlanRoute(f.plan.Load, 0)("intranet.example").Address != "" {
					t.Fatalf("withdrawn: %v", s)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("the direct access stays open")
			}
		}
	}
	f.give(plan(60000))
	if up, _ := open(); !up {
		t.Fatal("not open")
	}
	_, before := open()
	f.give(plan(150))
	if up, n := open(); !up || n != before {
		t.Fatal("a presence proved again applies everything again")
	}
	expired()
	f.give(plan(60000))
	if up, _ := open(); !up {
		t.Fatal("proved again, not open")
	}
	// A plan without presence is not touched by the former expiry.
	f.give(plan(50))
	f.give(&fwvmv1.Plan{Generation: 4, Environments: []*fwvmv1.Environment{{Index: 0}}})
	_, before = open()
	time.Sleep(100 * time.Millisecond)
	if _, n := open(); n != before {
		t.Fatal("expiry of a former plan")
	}
	f.give(plan(0))
	if up, _ := open(); up {
		t.Fatal("opened without any time left")
	}
}
