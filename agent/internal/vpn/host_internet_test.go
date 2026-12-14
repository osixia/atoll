package vpn

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/agent/internal/fwvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The computer may go without direct Internet even without a private
// network, and stays so when its last one goes; an islet may not.
func TestHostWithoutDirectInternet(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian", HostEnvironment}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	ctx := context.Background()
	set := func(env string, on bool) *agentv1.Response {
		return s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: env, Enabled: on})
	}
	if set("debian", true).Error == "" {
		t.Fatal("an islet kept within no tunnel at all")
	}
	if r := set(HostEnvironment, true); r.Error != "" || !slices.Equal(r.TunnelsOnly, []string{HostEnvironment}) {
		t.Fatalf("the computer without direct Internet: %v", r)
	}
	id := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()}).Vpns[0].Id
	s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: HostEnvironment}}})
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id}); r.Error != "" || !slices.Equal(r.TunnelsOnly, []string{HostEnvironment}) {
		t.Fatalf("its last private network gone, the computer goes directly again: %v", r)
	}
	if ip := routeOf(s, HostEnvironment, "wikipedia.org"); ip != "" {
		t.Fatalf("a name asked directly: %s", ip)
	}
	if r := set(HostEnvironment, false); r.Error != "" || len(r.TunnelsOnly) != 0 {
		t.Fatalf("direct Internet given back: %v", r)
	}
}

// Without direct Internet nor private network, the computer reaches only
// its exceptions: the time, never the rest.
func TestHostPlanWithoutDirectInternet(t *testing.T) {
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	fw := &fakeFirewall{}
	l := &Linux{Environments: []string{"debian"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: fw, NetworkVM: true,
		Upstream: func() ([]string, []string) { return []string{"192.168.1.1"}, []string{"192.168.1.1"} },
		Run:      func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve:  func(context.Context, string) ([]netip.Addr, error) { return nil, nil }}
	l.SetTunnelsOnly([]string{HostEnvironment})
	if err := l.Apply(context.Background(), []*agentv1.Vpn{}); err != nil {
		t.Fatal(err)
	}
	plan := fw.plans[len(fw.plans)-1]
	host := plan.Environments[len(plan.Environments)-1]
	if !host.Required || len(host.Open) != 0 || !slices.Equal(host.Direct, []string{"192.168.1.1:123"}) {
		t.Fatalf("computer: %v", host)
	}
	if plan.Environments[0].Required {
		t.Error("the islet lost its direct Internet")
	}
	if err := fwvm.Validate(plan); err != nil {
		t.Error(err)
	}
}
