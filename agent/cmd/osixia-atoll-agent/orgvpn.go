package main

import (
	"log"
	"maps"
	"slices"

	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/policy"
)

// orgVPNs are the private networks of the organisation p gives that this
// computer runs: WireGuard by computer, IKEv2 by person or by computer
// (strongSwan in the VPN VM, ARCHITECTURE.md 9).
func orgVPNs(p policy.Policy) []vpn.Given {
	var given []vpn.Given
	for _, key := range slices.Sorted(maps.Keys(p.VPNs)) {
		v := p.VPNs[key]
		g := vpn.Given{Key: key, Name: v.Name, Endpoint: v.Endpoint,
			AllowedIPs: v.AllowedIPs, DNS: v.DNS, DNSDomains: v.DNSDomains, Keepalive: uint32(v.Keepalive),
			ProbeURL: v.ProbeURL, ProbeText: v.ProbeText, ProbeSigner: v.ProbeSigner}
		switch {
		case v.Type == policy.VPNWireGuard && v.Auth == policy.AuthComputer:
			g.ServerKey = v.ServerKey
		case v.Type == policy.VPNIKEv2:
			g.IKEv2 = &vpn.GivenIKEv2{ServerID: v.ServerID, CA: v.CA, Computer: v.Auth == policy.AuthComputer, Algorithms: v.Algorithms}
		default:
			log.Printf("network: private network %s of the policy: %s by %s not run yet", key, v.Type, v.Auth)
			continue
		}
		given = append(given, g)
	}
	return given
}
