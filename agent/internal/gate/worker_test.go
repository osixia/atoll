package gate

import (
	"strings"
	"testing"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"google.golang.org/protobuf/proto"
)

func TestWorkerOutputIsLimitedToAllowedDNS(t *testing.T) {
	p := &fwvmv1.Plan{Resolvers: []string{"192.0.2.53"}, Environments: []*fwvmv1.Environment{{Index: 0, Required: true,
		Dns: []*fwvmv1.DnsRoute{{Domain: ".", Server: "10.8.0.1", Source: "10.203.254.16"},
			{Domain: "closed.example", Server: "10.9.0.1", Source: "10.203.254.17", Shut: true}}}}}
	g := &Gate{Links: Indices(1), Uplink: "at-fwu"}
	rules := g.workerOutput(p)
	if !strings.Contains(rules, `meta skuid 64001 oifname "at-vpnc" ip saddr 10.203.254.16 ip daddr 10.8.0.1`) ||
		strings.Contains(rules, "192.0.2.53") || strings.Contains(rules, "10.9.0.1") || !strings.HasSuffix(rules, "meta skuid 64001 drop\n") {
		t.Fatal(rules)
	}
	p.Closed = true
	if rules := g.workerOutput(p); strings.Contains(rules, "th dport 53 accept") {
		t.Fatal(rules)
	}
}

func TestSameRoutingOnlyIgnoresPermissions(t *testing.T) {
	g := &Gate{Links: Indices(3)}
	former := plan()
	next := proto.Clone(former).(*fwvmv1.Plan)
	next.Environments[1].Open = append(next.Environments[1].Open, next.Environments[1].Shut...)
	next.Environments[1].Shut = nil
	if !g.SameRouting(former, next) {
		t.Fatal("handshake changed routes")
	}
	for name, change := range map[string]func(*fwvmv1.Plan){
		"destination": func(p *fwvmv1.Plan) { p.Environments[1].Open = append(p.Environments[1].Open, "10.7.0.0/24") },
		"required":    func(p *fwvmv1.Plan) { p.Environments[0].Required = true },
		"internal":    func(p *fwvmv1.Plan) { p.Environments[0].Internal = []string{"10.1.0.0/16"} },
		"exception":   func(p *fwvmv1.Plan) { p.Environments[0].Direct = []string{"192.0.2.3:123"} },
	} {
		t.Run(name, func(t *testing.T) {
			n := proto.Clone(next).(*fwvmv1.Plan)
			change(n)
			if g.SameRouting(former, n) {
				t.Fatal("route change missed")
			}
		})
	}
}
