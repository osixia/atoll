package main

import (
	"os"
	"os/exec"
	"sync/atomic"

	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/policy"
)

// Lending a device of the USB VM to the computer (ARCHITECTURE.md 11.6.1,
// internal/usbvm/lend.go): osixia-atoll-agent decides, by the policy that applies,
// for the devices the computer can drive.

// lendPolicy gives the policy that applies, once osixia-atoll-agent read it; until
// then, nothing is lent without the person (policy.LendAsk).
var lendPolicy atomic.Pointer[func() policy.Policy]

func lendMode() policy.Lend {
	if applied := lendPolicy.Load(); applied != nil {
		return lendMemory.Load().Mode((*applied)())
	}
	return policy.LendAsk
}

// displayLinkManager is the closed program that draws the screens of a
// DisplayLink dock, from the package of DisplayLink (ARCHITECTURE.md 10.2).
const displayLinkManager = "/usr/lib/displaylink-driver/DisplayLinkManager"

// canLend tells why the computer cannot drive the devices that need
// lending, empty when it can: the driver of the screens of DisplayLink
// (evdi) and its program must be there. Read at each decision, rare.
func canLend() string {
	if _, err := os.Stat(displayLinkManager); err != nil {
		return "le pilote DisplayLink n’est pas installé sur cet ordinateur"
	}
	if _, err := os.Stat("/sys/module/evdi"); err != nil {
		if exec.Command("/usr/sbin/modprobe", "-n", "-q", "evdi").Run() != nil {
			return "le pilote DisplayLink n’est pas installé sur cet ordinateur"
		}
	}
	return ""
}

// lendNetwork gives the network VM of the moment, where the network card
// of a device lent goes; without it, that card is not authorized.
var lendNetwork atomic.Pointer[func() *netvm.Manager]

func lentNetwork() usbvm.LentNetwork {
	if now := lendNetwork.Load(); now != nil {
		if n := (*now)(); n != nil {
			return n
		}
	}
	return nil
}

// lendMemory keeps the docks lent without question, the same for every USB
// VM of the session (main, --lend-store).
var lendMemory atomic.Pointer[usbvm.LendMemory]

// withLending gives a USB VM the policy of the lendings, what the computer
// can drive, the docks lent without question, and the network VM.
func withLending(m *usbvm.Manager) *usbvm.Manager {
	if m != nil {
		m.LendSetBy = func() string {
			if applied := lendPolicy.Load(); applied != nil {
				p := (*applied)()
				if policy.Imposed(p.Lend, p.Imposed) {
					return policy.SetBy(p.Locked, "lend")
				}
			}
			return ""
		}
		m.LendMode, m.CanLend, m.LentNetwork, m.LendMemory = lendMode, canLend, lentNetwork, lendMemory.Load()
	}
	return m
}
