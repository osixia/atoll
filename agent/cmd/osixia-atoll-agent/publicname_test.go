package main

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

type fakeBluetooth struct{ names []string }

func (f *fakeBluetooth) Set(name string) { f.names = append(f.names, name) }

type fakeNetwork struct{ hostnames []string }

func (f *fakeNetwork) SetHostname(h string) error { f.hostnames = append(f.hostnames, h); return nil }

// The public name is that of the configuration of the computer: it goes to
// Bluetooth as it is and to the network VM as a host name; without, the
// neutral name, no host name in DHCP.
func TestPublicName(t *testing.T) {
	computer := policy.Computer{PublicName: &policy.Setting[string]{Value: "Portable d’Élise"}}
	bt, network := &fakeBluetooth{}, &fakeNetwork{}
	p := &publicNames{bluetooth: bt, network: network, name: func() string {
		if n := computer.PublicName; n != nil {
			return n.Value
		}
		return ""
	}}
	p.apply()
	if len(bt.names) != 1 || bt.names[0] != "Portable d’Élise" || len(network.hostnames) != 1 || network.hostnames[0] != "portable-d-elise" {
		t.Fatalf("applied: %v, %v", bt.names, network.hostnames)
	}
	computer = policy.Computer{}
	p.apply()
	if network.hostnames[len(network.hostnames)-1] != "" || bt.names[len(bt.names)-1] != "" {
		t.Fatalf("neutral: %v, %v", bt.names, network.hostnames)
	}
}
