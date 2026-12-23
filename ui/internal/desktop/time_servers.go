package desktop

import (
	"context"
	"errors"
	"strings"

	"github.com/osixia/atoll/contracts/policy"
)

type TimeServers struct {
	Names    []string `json:"names"`
	Defaults []string `json:"defaults"`
	Imposed  bool     `json:"imposed"`
}

func (a *App) timeServers() *TimeServers {
	if !a.onISO() {
		return nil
	}
	c := a.computer()
	return &TimeServers{Names: c.TimeServerNames(), Defaults: policy.DefaultTimeServers(), Imposed: c.TimeServersImposed()}
}

// SetTimeServers uses the reserved computer operation only for a change
// by the administrator. The agent checks both operations independently.
func (p *API) SetTimeServers(names []string, imposed, administrator bool) error {
	a := p.app
	if !a.onISO() {
		return errors.New("Cet ordinateur gère lui-même sa mise à l’heure.")
	}
	for i, n := range names {
		names[i] = strings.ToLower(strings.TrimSpace(n))
	}
	if len(names) > 0 {
		if err := policy.ValidateTimeServers(names); err != nil {
			return err
		}
	}
	if !administrator {
		if imposed {
			return errImposed
		}
		return a.editPolicyBy(func(ctx context.Context) error { return a.Agent.SetTimeServers(ctx, names) })
	}
	return a.editComputer(func(c *policy.Computer) error {
		*c = c.Normalized()
		c.TimeServers = nil
		if len(names) > 0 || imposed {
			if len(names) == 0 {
				names = policy.DefaultTimeServers()
			}
			c.TimeServers = &policy.Setting[[]string]{Value: names, Imposed: imposed}
		}
		return nil
	})
}
