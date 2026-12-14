package gate

import (
	"fmt"
	"slices"
	"strings"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/agent/internal/vpnvm"
)

// The parser may ask the resolvers allowed by the plan only, from their
// expected address and interface. It cannot create an arbitrary Internet
// connection if compromised. Preopened client listeners belong to init and
// are permanently bound to each guest link; the unprivileged worker cannot
// remove that binding. This is a union of the guests' DNS rights, not a
// guarantee of DNS integrity against a compromised shared DNS process.
func (g *Gate) workerOutput(plan *fwvmv1.Plan) string {
	var b strings.Builder
	// Accepted TCP sockets are owned by the process doing accept(), even
	// when init opened their listener. Replies stay on that guest's link.
	for _, i := range g.Links {
		fmt.Fprintf(&b, "add rule inet osixia-atoll output meta skuid %d oifname %q ip saddr %s ip daddr %s tcp sport 53 ct state established accept\n", vminit.WorkerUID, Tap(i), Gateway(i), Guest(i))
	}
	seen := map[string]bool{}
	allow := func(server, source, device string) {
		key := server + " " + source + " " + device
		if seen[key] {
			return
		}
		seen[key] = true
		fmt.Fprintf(&b, "add rule inet osixia-atoll output meta skuid %d oifname %q ip saddr %s ip daddr %s meta l4proto { tcp, udp } th dport 53 accept\n", vminit.WorkerUID, device, source, server)
	}
	if plan != nil && !plan.Closed {
		for _, e := range plan.Environments {
			if !slices.Contains(g.Links, int(e.Index)) {
				continue
			}
			direct := !e.Closed && !e.Required
			for _, r := range e.Dns {
				if r.Direct {
					direct = true
					continue
				}
				if e.Closed || r.Shut {
					continue
				}
				if r.Internal {
					allow(r.Server, "10.203.253.2", g.Uplink)
				} else {
					allow(r.Server, r.Source, vpnvm.ClearTap)
				}
			}
			if direct && len(plan.Resolvers) != 0 {
				allow(plan.Resolvers[0], "10.203.253.2", g.Uplink)
			}
		}
	}
	fmt.Fprintf(&b, "add rule inet osixia-atoll output meta skuid %d drop\n", vminit.WorkerUID)
	return b.String()
}
