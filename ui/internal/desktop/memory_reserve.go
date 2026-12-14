package desktop

import (
	"slices"

	"github.com/osixia/atoll/contracts/policy"
)

// MemoryReserve is the memory kept for this computer, never given to the
// islets (ARCHITECTURE.md 11.1.1), in gibibytes, and its choices.
type MemoryReserve struct {
	GiB     int   `json:"gib"`
	Choices []int `json:"choices"`
}

func (a *App) memoryReserve() MemoryReserve {
	return MemoryReserve{GiB: a.computer().MemoryReserveGiB(), Choices: policy.MemoryReserveChoices}
}

// SetComputerMemoryReserve, in the administrator mode, sets the memory kept
// for this computer; osixia-atoll-agent refuses a value not offered and counts it
// before every islet starts.
func (p *API) SetComputerMemoryReserve(gib int) error {
	if !slices.Contains(policy.MemoryReserveChoices, gib) {
		return errBatteryRule
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		c.MemoryReserve = &policy.Setting[int]{Value: gib, Imposed: true}
		return nil
	})
}
