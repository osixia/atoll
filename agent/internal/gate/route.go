package gate

import (
	"strings"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vpnvm"
)

// PlanRoute routes the names of the environment index as the current plan
// says: to the DNS of the first tunnel whose domain covers the name,
// through the VPN VM, refused while that tunnel is down; to the resolvers
// of the plan otherwise, unless the environment requires its tunnels;
// nowhere while it is closed. A direct route sends its names to the
// resolvers of the plan before anything, even while it is closed.
func PlanRoute(current func() *fwvmv1.Plan, index int) Route {
	return func(name string) Upstream {
		plan := current()
		e := environment(plan, index)
		if plan == nil || plan.Closed || e == nil {
			return Upstream{}
		}
		n := strings.ToLower(name)
		covers := func(d string) bool { d = strings.ToLower(d); return d == "." || n == d || strings.HasSuffix(n, "."+d) }
		// The names that go outside the tunnels, even for an environment
		// required or closed: those of the servers of its tunnels.
		for _, r := range e.Dns {
			if r.Direct && strings.EqualFold(n, r.Domain) {
				if len(plan.Resolvers) == 0 {
					return Upstream{}
				}
				return Upstream{Address: plan.Resolvers[0], Bootstrap: true}
			}
		}
		if e.Closed {
			return Upstream{}
		}
		for _, r := range e.Dns {
			if !r.Direct && covers(r.Domain) {
				if r.Shut {
					return Upstream{}
				}
				// An internal DNS is reached directly by the network.
				if r.Internal {
					return Upstream{Address: r.Server}
				}
				// From the address of its tunnel, into that tunnel alone.
				if r.Source == "" {
					return Upstream{}
				}
				return Upstream{Address: r.Server, Device: vpnvm.ClearTap, Source: r.Source}
			}
		}
		if e.Required || len(plan.Resolvers) == 0 {
			return Upstream{}
		}
		return Upstream{Address: plan.Resolvers[0]}
	}
}
