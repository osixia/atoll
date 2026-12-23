package vpn

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestNTSOutsideTunnels(t *testing.T) {
	old := timeDir
	timeDir = filepath.Join(t.TempDir(), "time")
	defer func() { timeDir = old }()
	names := []string{"clock.example.org"}
	var commands []string
	var lookups int
	a := "192.0.2.34"
	fw := &fakeFirewall{}
	l := &Linux{NetworkVM: true, VM: &fakeVM{}, Firewall: fw, TimeServers: func() []string { return names },
		Upstream: func() ([]string, []string) { return []string{"192.0.2.1"}, []string{"192.0.2.55"} },
		Run: func(_ context.Context, path, input string, args ...string) (string, error) {
			if filepath.Base(path) == "systemctl" {
				commands = append(commands, strings.Join(args, " "))
			}
			return "", nil
		},
		Resolve: func(_ context.Context, name string) ([]netip.Addr, error) {
			lookups++
			if !slices.Contains(names, name) {
				t.Fatalf("unconfigured source %s", name)
			}
			if a == "" {
				return nil, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr(a)}, nil
		}}
	ctx := context.Background()
	vpns := []*agentv1.Vpn{}
	check := func(want string) {
		t.Helper()
		plan := fw.plans[len(fw.plans)-1]
		if err := fwvm.Validate(plan); err != nil {
			t.Fatal(err)
		}
		host := plan.Environments[0]
		if host.Index != fwvm.HostIndex || len(host.Direct) > 0 || want != "" && !slices.Equal(host.Nts, []string{want}) || want == "" && len(host.Nts) > 0 {
			t.Fatal(host)
		}
		rules := l.Rules(vpns)
		if strings.Contains(rules, "192.0.2.55") || !strings.Contains(rules, `meta skuid "_chrony" drop`) {
			t.Fatal(rules)
		}
		if want != "" {
			for _, port := range []string{"tcp dport 4460", "udp dport 123"} {
				if !strings.Contains(rules, "ip daddr "+want+" "+port) {
					t.Fatal(rules)
				}
			}
		}
	}
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	check(a)
	for file, needle := range map[string]string{"hosts": a + " " + names[0], "chrony.conf": "server " + names[0] + " nts iburst"} {
		b, err := os.ReadFile(filepath.Join(timeDir, file))
		if err != nil || !strings.Contains(string(b), needle) || strings.Contains(string(b), "192.0.2.55") {
			t.Fatal(err, string(b))
		}
	}
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if lookups != 1 || !slices.Equal(commands, []string{"stop " + timeUnit, "--no-block restart " + timeUnit}) {
		t.Fatal(lookups, commands)
	}
	names = []string{"other.example.org"}
	a = ""
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	check("")
	if strings.Contains(l.Rules(vpns), "192.0.2.34") || commands[len(commands)-1] != "stop "+timeUnit {
		t.Fatal(commands)
	}
	a = "192.0.2.35"
	l.Retry()
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	check(a)
	if strings.Contains(l.Rules(nil), a) {
		t.Fatal("closed plan allowed time")
	}
}

func TestNTSFirewallValidation(t *testing.T) {
	p := func(index uint32, ips ...string) *fwvmv1.Plan {
		return &fwvmv1.Plan{Environments: []*fwvmv1.Environment{{Index: index, Closed: true, Nts: ips}}}
	}
	const a = "192.0.2.123"
	for _, bad := range []*fwvmv1.Plan{p(0, a), p(fwvm.HostIndex, "127.0.0.1"), p(fwvm.HostIndex, a, a), p(fwvm.HostIndex, "ff02::1"), p(fwvm.HostIndex, a+":80")} {
		if fwvm.Validate(bad) == nil {
			t.Fatal(bad)
		}
	}
	if fwvm.Widens(p(fwvm.HostIndex, a), p(fwvm.HostIndex)) {
		t.Fatal("NTS revocation treated as a widening")
	}
}
