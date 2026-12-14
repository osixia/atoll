package main

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// WireGuard by computer, IKEv2 by person and by computer run.
func TestOrgVPNsOfThePolicy(t *testing.T) {
	ca := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	p := policy.Policy{VPNs: map[string]policy.OrgVPN{
		"bureau": {Name: "Bureau", Type: policy.VPNWireGuard, Auth: policy.AuthComputer, Endpoint: "a:51820", ServerKey: "k", AllowedIPs: []string{"10.0.0.0/8"}},
		"siege":  {Name: "Siège", Type: policy.VPNIKEv2, Auth: policy.AuthPerson, Endpoint: "b:500", ServerID: "b", CA: ca, AllowedIPs: []string{"10.1.0.0/16"}},
		"usine":  {Name: "Usine", Type: policy.VPNIKEv2, Auth: policy.AuthComputer, Endpoint: "c:500", ServerID: "c", CA: ca, AllowedIPs: []string{"10.2.0.0/16"}},
	}}
	given := orgVPNs(p)
	if len(given) != 3 || given[0].Key != "bureau" || given[0].IKEv2 != nil || given[0].ServerKey != "k" ||
		given[1].Key != "siege" || given[1].IKEv2 == nil || given[1].IKEv2.ServerID != "b" || given[1].IKEv2.CA != ca || given[1].IKEv2.Computer || given[1].ServerKey != "" ||
		given[2].Key != "usine" || given[2].IKEv2 == nil || !given[2].IKEv2.Computer {
		t.Fatalf("given %+v", given)
	}
}
