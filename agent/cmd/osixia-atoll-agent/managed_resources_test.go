package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/policy"
)

func TestWithCPUsChangesTopologyToo(t *testing.T) {
	raw := `<domain type='kvm'>
  <vcpu placement='static'>4</vcpu>
  <cpu mode='host-passthrough' check='none' migratable='on'>
    <topology sockets='1' dies='1' clusters='1' cores='4' threads='1'/>
  </cpu>
</domain>`
	out, err := withCPUs([]byte(raw), 6)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<vcpu placement='static'>6</vcpu>", "<topology sockets='1' dies='1' cores='6' threads='1'/>"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("%s missing in %s", want, out)
		}
	}
	// Processors online apart, or another topology, are not ours.
	for _, other := range []string{
		strings.Replace(raw, "placement='static'>4", "placement='static' current='2'>4", 1),
		strings.Replace(raw, "sockets='1'", "sockets='2'", 1),
	} {
		if _, err := withCPUs([]byte(other), 6); err == nil {
			t.Fatalf("accepted: %s", other)
		}
	}
}

// The virtualization of an islet is the person's choice unless its policy
// imposes it, whatever the interface asks (ARCHITECTURE.md 8.5, 11.1).
func TestVirtualizationOfIslet(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice", Publisher: "osixia", Islet: "windows", Instance: "dev", Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	m := &managedIslets{}
	if m.virtualization(entry.ID, owners, policy.Policy{}, false, false) {
		t.Fatal("allowed without a choice")
	}
	if !m.virtualization(entry.ID, owners, policy.Policy{}, true, true) {
		t.Fatal("the choice of the person not followed")
	}
	cut := policy.Policy{Islets: map[string]policy.Islet{"dev": {Image: "osixia/windows", Virtualization: &policy.Setting[bool]{Value: false, Imposed: true}}}}
	if m.virtualization(entry.ID, owners, cut, true, true) {
		t.Fatal("allowed against the policy")
	}
}
