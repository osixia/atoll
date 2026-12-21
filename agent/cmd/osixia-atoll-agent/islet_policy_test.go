package main

import (
	"testing"

	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/policy"
)

func TestNetworkBoundSeparatesProposalsFromRestrictions(t *testing.T) {
	mic := &policy.Setting[policy.Permission]{Value: true}
	net := &policy.Setting[policy.IsletNetwork]{Value: policy.IsletNetwork{
		Off: true, Local: true, TunnelsOnly: true, NoWired: true, NoWiFi: true,
	}}
	bound := networkBound(func() func(string) policy.Islet {
		return func(id string) policy.Islet {
			return policy.Islet{Network: net, Microphone: mic}
		}
	})
	b := bound("debian")
	p := b.Proposed
	if !p.Capture || !p.Local || !p.NoNetwork || !p.NoWired || !p.NoWiFi || !p.TunnelsOnly {
		t.Fatal("incomplete proposal", b)
	}
	if b != (vpn.Bound{Proposed: p}) {
		t.Fatal("proposal restricts a personal choice", b)
	}
	if locked := lockedBound(bound, func() bool { return true })("debian"); !locked.NoNetwork {
		t.Fatal("a proposal bypassed the lock")
	}
	mic.Imposed, net.Imposed = true, true
	mic.Value, net.Value.Local = false, false
	if got := bound("debian"); got != (vpn.Bound{NoCapture: true, NoLocal: true, NoNetwork: true, NoWired: true, NoWiFi: true, TunnelsOnly: true}) {
		t.Fatal("missing restriction", got)
	}
	mic.Value, net.Value = true, policy.IsletNetwork{Local: true}
	if got := bound("debian"); got != (vpn.Bound{}) {
		t.Fatal("an imposed permission granted access", got)
	}
}
