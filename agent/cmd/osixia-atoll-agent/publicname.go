package main

import (
	"log"

	"github.com/osixia/atoll/agent/internal/publicname"
)

// publicNames are where the public name of the computer goes: the Bluetooth
// adapters, and the cards of the network VM in DHCP, nil without it. name
// is the name of the configuration of the computer (ARCHITECTURE.md 8.4),
// empty for the neutral one.
type publicNames struct {
	name      func() string
	bluetooth interface{ Set(string) }
	network   interface{ SetHostname(string) error }
}

// apply gives the name to the Bluetooth adapters and the network VM.
func (p *publicNames) apply() {
	name := p.name()
	if p.bluetooth != nil {
		p.bluetooth.Set(name)
	}
	if p.network != nil {
		if err := p.network.SetHostname(publicname.Hostname(name)); err != nil {
			log.Printf("public name: network: %v", err)
		}
	}
}

// bothNames gives the name to the adapters of the host and to that of the
// Bluetooth VM.
type bothNames []interface{ Set(string) }

func (b bothNames) Set(name string) {
	for _, s := range b {
		s.Set(name)
	}
}
