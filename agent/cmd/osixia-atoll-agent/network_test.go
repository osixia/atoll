package main

import (
	"context"
	"testing"

	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// Every response tells the captive portal test of the policy of the moment,
// with or without the network VM.
func TestResponsesTellThePortalTest(t *testing.T) {
	p := policy.Policy{CaptivePortal: &policy.CaptivePortal{URL: "http://a.example/test", Answer: "ok"}}
	call := withNetwork(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, noNetwork, func() netvm.Rules { return networkRules(p) }, func() personaldir.Files { return nil })
	response := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if response.PortalUrl != "http://a.example/test" || response.PortalAnswer != "ok" {
		t.Fatal(response)
	}
	p = policy.Policy{}
	if response := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); response.PortalUrl != policy.DefaultPortalURL {
		t.Fatal(response)
	}
}

// The kinds of networks the policy imposes off are those the network VM
// keeps off; a proposed kind forbids nothing.
func TestNetworkRulesOfThePolicy(t *testing.T) {
	if r := networkRules(policy.Policy{}); r.ForbidOpen || r.ForbidWeak || r.ForbidRelayed || r.PortalURL != policy.DefaultPortalURL || r.PortalAnswer != policy.DefaultPortalAnswer {
		t.Fatalf("without policy: %+v", r)
	}
	kinds := policy.NetworkKinds{WeakWiFi: true}
	if r := networkRules(policy.Policy{NetworkKinds: &policy.Setting[policy.NetworkKinds]{Value: kinds}}); r.ForbidOpen || r.ForbidRelayed {
		t.Fatalf("proposed: %+v", r)
	}
	r := networkRules(policy.Policy{NetworkKinds: &policy.Setting[policy.NetworkKinds]{Value: kinds, Imposed: true}, CaptivePortal: &policy.CaptivePortal{}})
	if !r.ForbidOpen || r.ForbidWeak || !r.ForbidRelayed || r.PortalURL != "" || r.PortalAnswer != "" {
		t.Fatalf("imposed: %+v", r)
	}
}

// The refusals of the Wi-Fi of the policy say who set them: the
// organisation for what its MDM locks, the administrator otherwise.
func TestNetworkRulesSayWhoSetTheWiFi(t *testing.T) {
	if r := networkRules(policy.Policy{}); r.OrgBy != policy.SetByAdministrator || r.OnlyOrgBy != policy.SetByAdministrator {
		t.Fatalf("without MDM: %q %q", r.OrgBy, r.OnlyOrgBy)
	}
	r := networkRules(policy.Policy{Locked: map[string]policy.Lock{"wifiNetworks": policy.LockPerson}})
	if r.OrgBy != policy.SetByOrganization || r.OnlyOrgBy != policy.SetByAdministrator {
		t.Fatalf("Wi-Fi locked by the MDM: %q %q", r.OrgBy, r.OnlyOrgBy)
	}
}

// The Wi-Fi and the cables the policy imposes off go to the network VM.
func TestRadiosOfThePolicyToTheNetworkVM(t *testing.T) {
	off := &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	if r := networkRules(policy.Policy{WiFi: off}); !r.ForbidWiFi || r.ForbidCable {
		t.Fatalf("Wi-Fi off: %+v", r)
	}
	if r := networkRules(policy.Policy{Cable: off, WiFi: &policy.Setting[policy.Permission]{Value: false}}); r.ForbidWiFi || !r.ForbidCable {
		t.Fatalf("cable off: %+v", r)
	}
}
