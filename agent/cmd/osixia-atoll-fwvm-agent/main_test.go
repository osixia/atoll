package main

import (
	"context"
	"errors"
	"strings"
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
