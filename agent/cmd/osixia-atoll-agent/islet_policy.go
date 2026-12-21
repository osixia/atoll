package main

import (
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/policy"
)

// isletsNow gives what the policy that applies gives the islets, read once
// for each use: by its identifier here, each islet named as the policy
// names it (policy.NamedIslet), an instance by the name and the image
// osixia-atoll-agent kept when it added it, never what the interface says; nothing
// for one added under no instance name.
func isletsNow(trusted *envlist.List, applied func() policy.Policy) func() func(id string) policy.Islet {
	return func() func(id string) policy.Islet {
		p := applied()
		keys := map[string]policy.Named{}
		for _, e := range trusted.Entries() {
			keys[e.ID] = policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet)
		}
		return func(id string) policy.Islet { return p.IsletOf(keys[id]) }
	}
}

// isletNames tells how the policy names each islet of trusted, by its
// identifier, as isletsNow does.
func isletNames(trusted *envlist.List) func() func(id string) policy.Named {
	return func() func(id string) policy.Named {
		keys := map[string]policy.Named{}
		for _, e := range trusted.Entries() {
			keys[e.ID] = policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet)
		}
		return func(id string) policy.Named { return keys[id] }
	}
}

// The network service applies proposals only where the person has no
// choice recorded. Only imposed restrictions can refuse a change.
func networkBound(islets func() func(id string) policy.Islet) func(env string) vpn.Bound {
	return func(env string) vpn.Bound {
		i := islets()(env)
		var b vpn.Bound
		if m := i.Microphone; m != nil {
			b.NoCapture = m.Imposed && !bool(m.Value)
			b.Proposed.Capture = !m.Imposed && bool(m.Value)
		}
		if n := i.Network; n != nil {
			if n.Imposed {
				b.NoNetwork, b.NoLocal, b.TunnelsOnly = n.Value.Off, !n.Value.Local, n.Value.TunnelsOnly
				b.NoWired, b.NoWiFi = n.Value.NoWired, n.Value.NoWiFi
			} else {
				b.Proposed.NoNetwork, b.Proposed.Local, b.Proposed.TunnelsOnly = n.Value.Off, n.Value.Local, n.Value.TunnelsOnly
				b.Proposed.NoWired, b.Proposed.NoWiFi = n.Value.NoWired, n.Value.NoWiFi
			}
		}
		return b
	}
}

// lockedBound cuts the network of every islet while locked: the vault the
// policy requires is not open (vaults.Locked). Read without waiting.
func lockedBound(bound func(env string) vpn.Bound, locked func() bool) func(env string) vpn.Bound {
	return func(env string) vpn.Bound {
		b := bound(env)
		if locked() {
			b.NoNetwork = true
		}
		return b
	}
}

// resolve reads the islets now, nil without.
func resolve(islets func() func(id string) policy.Islet) func(id string) policy.Islet {
	if islets == nil {
		return nil
	}
	return islets()
}
