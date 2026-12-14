package policybundle

import (
	"maps"
	"strings"

	"github.com/osixia/atoll/contracts/policy"
)

// The secrets of a policy (ARCHITECTURE.md 8.6): the password of a Wi-Fi of
// the organisation ("wifi:" and its key). Each goes into an export only when
// chosen, one by one; an entry whose secret is not chosen is left out of the
// policy exported. The tokens of the private catalogs the policy gives are
// not in it, but in the space of the person (transferstate).

// PolicySecret tells a secret of the policy, beside those of the person's
// space.
func PolicySecret(key string) bool {
	return strings.HasPrefix(key, "wifi:")
}

// PolicySecrets gives the secrets of p, by key, with the name shown.
func PolicySecrets(p policy.Policy) map[string]string {
	names := map[string]string{}
	for key, network := range p.WiFiNetworks {
		if network.Value.Password != "" {
			names["wifi:"+key] = "Wi-Fi « " + network.Value.SSID + " »"
		}
	}
	return names
}

// WithSecrets gives p without the entries whose secret chosen does not
// take.
func WithSecrets(p policy.Policy, chosen []string) policy.Policy {
	taken := map[string]bool{}
	for _, key := range chosen {
		taken[key] = true
	}
	p.WiFiNetworks = maps.Clone(p.WiFiNetworks)
	for key, network := range p.WiFiNetworks {
		if network.Value.Password != "" && !taken["wifi:"+key] {
			delete(p.WiFiNetworks, key)
		}
	}
	if len(p.WiFiNetworks) == 0 {
		p.WiFiNetworks = nil
	}
	return p
}
