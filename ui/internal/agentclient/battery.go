package agentclient

// BatteryGuard is the battery as osixia-atoll-agent watches it (ARCHITECTURE.md
// 10.3): Warning and Shutdown, the thresholds of the computer in percent;
// Low, on battery at the warning or under until plugged in; OffAt, when the
// countdown of the emergency shutdown ends, 0 without; TurningOff, the
// countdown over, the islets to close before osixia-atoll-agent turns the computer
// off itself at ForcedAt. Times in Unix milliseconds.
type BatteryGuard struct {
	Warning    int   `json:"warning"`
	Shutdown   int   `json:"shutdown"`
	Low        bool  `json:"low"`
	OffAt      int64 `json:"offAt"`
	TurningOff bool  `json:"turningOff"`
	ForcedAt   int64 `json:"forcedAt"`
}

// Battery is the battery as the last response said; nothing while the agent
// is away.
func (c *Client) Battery() BatteryGuard {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.battery
	if b == nil || !c.state.Available {
		return BatteryGuard{}
	}
	return BatteryGuard{Warning: int(b.Warning), Shutdown: int(b.Shutdown), Low: b.Low, OffAt: b.OffAt, TurningOff: b.TurningOff, ForcedAt: b.ForcedAt}
}

// StartOffAt is when the computer turns off for its start screen left
// alone, during the last minute (ARCHITECTURE.md 6.0.1), Unix milliseconds;
// 0 otherwise, and while the agent is away.
func (c *Client) StartOffAt() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return 0
	}
	return c.startOffAt
}
