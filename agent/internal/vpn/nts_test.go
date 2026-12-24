package vpn

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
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
	l := &Linux{NetworkVM: true, VM: &fakeVM{}, Firewall: fw, TimeServers: func() policy.TimeServers { return policy.TimeServers{Names: names} },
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

// ntsBench follows the addresses given to chrony and to the firewall VM, and
// the commands of its service, as the answers of the DNS change.
type ntsBench struct {
	t         *testing.T
	l         *Linux
	fw        *fakeFirewall
	names     []string
	authority string
	answers   map[string][]string // none: the lookup fails
	lookups   int
	commands  []string
}

func newNTSBench(t *testing.T, answers map[string][]string, names ...string) *ntsBench {
	old := timeDir
	timeDir = filepath.Join(t.TempDir(), "time")
	t.Cleanup(func() { timeDir = old })
	b := &ntsBench{t: t, fw: &fakeFirewall{}, names: names, answers: answers}
	b.l = &Linux{NetworkVM: true, VM: &fakeVM{}, Firewall: b.fw, TimeServers: func() policy.TimeServers { return policy.TimeServers{Names: b.names, Authority: b.authority} },
		Run: func(_ context.Context, path, _ string, args ...string) (string, error) {
			if filepath.Base(path) == "systemctl" {
				b.commands = append(b.commands, args[len(args)-2])
			}
			return "", nil
		},
		Resolve: func(_ context.Context, name string) ([]netip.Addr, error) {
			b.lookups++
			var out []netip.Addr
			for _, a := range b.answers[name] {
				out = append(out, netip.MustParseAddr(a))
			}
			if out == nil {
				return nil, errors.New("no DNS answer")
			}
			return out, nil
		}}
	b.apply()
	return b
}

func (b *ntsBench) apply() {
	b.t.Helper()
	if err := b.l.Apply(context.Background(), []*agentv1.Vpn{}); err != nil {
		b.t.Fatal(err)
	}
}

// after refreshes once the last resolution is d old, and gives the lookups made.
func (b *ntsBench) after(d time.Duration) int {
	b.t.Helper()
	b.l.clock.at = time.Now().Add(-d)
	n := b.lookups
	if err := b.l.Refresh(context.Background(), []*agentv1.Vpn{}); err != nil {
		b.t.Fatal(err)
	}
	return b.lookups - n
}

// check wants these lines in the hosts file of chrony, the same addresses in
// the firewall VM and the host's rules, and chrony started this many times.
func (b *ntsBench) check(starts int, hosts ...string) {
	b.t.Helper()
	raw, err := os.ReadFile(filepath.Join(timeDir, "hosts"))
	if err != nil || string(raw) != strings.Join(hosts, "\n")+"\n" {
		b.t.Fatalf("hosts %q, %v, want %q", raw, err, hosts)
	}
	var want []string
	rules := b.l.Rules([]*agentv1.Vpn{})
	for _, h := range hosts {
		a, _, _ := strings.Cut(h, " ")
		want = append(want, a)
		if !strings.Contains(rules, "ip daddr "+a+" tcp dport 4460") {
			b.t.Fatal(rules)
		}
	}
	plan := b.fw.plans[len(b.fw.plans)-1]
	if got := plan.Environments[0].Nts; !slices.Equal(got, want) || strings.Count(rules, "tcp dport 4460 meta") != len(want) {
		b.t.Fatalf("firewall %v, want %v\n%s", got, want, rules)
	}
	n := 0
	for _, c := range b.commands {
		if c == "restart" {
			n++
		}
	}
	if n != starts || b.commands[len(b.commands)-1] != "restart" {
		b.t.Fatalf("commands %v, want %d starts", b.commands, starts)
	}
}

func TestNTSKeepsAddressWhateverTheOrder(t *testing.T) {
	b := newNTSBench(t, map[string][]string{"a.example.org": {"192.0.2.1", "192.0.2.2", "192.0.2.3"}}, "a.example.org")
	for range 4 {
		a := b.answers["a.example.org"]
		b.answers["a.example.org"] = append(slices.Clone(a[1:]), a[0])
		if b.after(resolveTime) != 1 {
			t.Fatal("not resolved again")
		}
		b.check(1, "192.0.2.1 a.example.org")
	}
}

func TestNTSKeepsAddressWhenLookupFails(t *testing.T) {
	b := newNTSBench(t, map[string][]string{"a.example.org": {"192.0.2.1"}, "b.example.org": {"192.0.2.2"}}, "a.example.org", "b.example.org")
	both := []string{"192.0.2.1 a.example.org", "192.0.2.2 b.example.org"}
	b.answers = map[string][]string{"b.example.org": {"192.0.2.2"}}
	b.after(resolveTime)
	b.check(1, both...)
	b.answers = nil
	b.after(resolveTime)
	b.check(1, both...)
	// Another list forgets them at once, even without an answer.
	b.names = []string{"c.example.org", "a.example.org"}
	b.apply()
	if len(b.l.clock.addresses) != 0 || b.commands[len(b.commands)-1] != "stop" || strings.Contains(b.l.Rules([]*agentv1.Vpn{}), "192.0.2.") {
		t.Fatal(b.l.clock.addresses, b.commands)
	}
}

func TestNTSFollowsServerMoved(t *testing.T) {
	b := newNTSBench(t, map[string][]string{"a.example.org": {"192.0.2.1"}, "b.example.org": {"192.0.2.2"}}, "a.example.org", "b.example.org")
	// The address b keeps is not taken by a, resolved first.
	b.answers["a.example.org"] = []string{"192.0.2.2", "192.0.2.3"}
	b.after(resolveTime)
	b.check(2, "192.0.2.3 a.example.org", "192.0.2.2 b.example.org")
}

func TestNTSResolvesLessOnceAServerIsKnown(t *testing.T) {
	b := newNTSBench(t, nil, "a.example.org", "b.example.org")
	if b.after(retryTime-time.Second) != 0 || b.after(retryTime) != 2 {
		t.Fatal("no address: want a try every 30 s")
	}
	b.answers = map[string][]string{"a.example.org": {"192.0.2.1"}}
	b.after(retryTime)
	b.check(1, "192.0.2.1 a.example.org")
	if n := b.after(retryTime); n != 0 {
		t.Fatalf("%d lookups after 30 s with a server known", n)
	}
	b.answers["b.example.org"] = []string{"192.0.2.2"}
	if b.after(resolveTime) != 2 {
		t.Fatal("missing name not resolved again")
	}
	b.check(2, "192.0.2.1 a.example.org", "192.0.2.2 b.example.org")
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

// Chrony trusts the certificate of its servers alone, and starts again with
// another, its servers unchanged.
func TestNTSTrustsOneAuthority(t *testing.T) {
	b := newNTSBench(t, map[string][]string{"a.example.org": {"192.0.2.1"}}, "a.example.org")
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(timeDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if conf := read("chrony.conf"); !strings.HasPrefix(conf, "nosystemcert\nntstrustedcerts /etc/chrony/osixia-atoll-authority.pem\n") || strings.Contains(conf, "nocerttimecheck") {
		t.Fatal(conf)
	}
	if read("authority.pem") != (policy.TimeServers{}).Root() {
		t.Fatal("not the certificate of the servers by default")
	}
	ca := policy.AuthorityPEM(authoritytest.Root(t, time.Now(), nil))
	b.authority = ca
	b.apply()
	b.check(2, "192.0.2.1 a.example.org")
	if read("authority.pem") != ca {
		t.Fatal("not the certificate of the organization")
	}
}
