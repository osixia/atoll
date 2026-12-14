package policy

import (
	"fmt"
	"slices"
)

// The memory kept for the computer (ARCHITECTURE.md 11.1.1): what the host
// itself needs (interface, agent, services, display), never given to the
// islets. It is the computer's, set by its administrator or its
// organisation; osixia-atoll-agent counts it before every islet starts.

// MemoryReserveChoices are the gibibytes kept; 2, the least, is what the
// tools of Osixia Atoll need.
var MemoryReserveChoices = []int{2, 3, 4, 6, 8}

// DefaultMemoryReserve is the reserve without a configuration.
const DefaultMemoryReserve = 2

// MemoryReserveGiB gives the gibibytes p keeps for the computer.
func (p Computer) MemoryReserveGiB() int {
	if p.MemoryReserve != nil {
		return p.MemoryReserve.Value
	}
	return DefaultMemoryReserve
}

func (p Computer) validateMemoryReserve() error {
	if s := p.MemoryReserve; s != nil && !slices.Contains(MemoryReserveChoices, s.Value) {
		return fmt.Errorf("mémoire gardée pour l’ordinateur invalide : %d Gio", s.Value)
	}
	return nil
}
