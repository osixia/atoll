package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/policy"
)

func TestInterruptedAllotmentNeedsRepair(t *testing.T) {
	const complete = `<domain><memory unit="MiB">512</memory><currentMemory unit="KiB">524288</currentMemory>
<memtune><hard_limit unit="KiB">3670016</hard_limit><soft_limit unit="MiB">2048</soft_limit></memtune></domain>`
	for _, field := range []string{"", "524288", "3670016", "2048"} {
		raw := complete
		if field != "" {
			raw = strings.Replace(raw, field, "1024", 1)
		}
		var def managedDefinition
		if err := xml.Unmarshal([]byte(raw), &def); err != nil {
			t.Fatal(err)
		}
		if def.memoryMatches(512, 3584, 2048) != (field == "") {
			t.Fatalf("unexpected memory match for %s", raw)
		}
	}
}

// Changing the topology redefines the entire domain. A definition based
// on the original XML must not restore the old memory or its limits.
func TestAllotmentChangesMemoryAndCPUs(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TRIAL", dir)
	virsh := `#!/bin/bash
set -eu
shift 3
case "$1" in
    dumpxml) echo "<domain><memory unit='KiB'>1048576</memory><vcpu>2</vcpu><cpu><topology sockets='1' dies='1' cores='2' threads='1'/></cpu></domain>" ;;
    define)
        xml=$(/bin/cat)
        [[ "$xml" == *"<vcpu placement='static'>1</vcpu>"* && "$xml" == *"cores='1'"* ]]
        printf '%s\n' "$xml" > "$TRIAL/definition" ;;
    setmaxmem|setmem|memtune) echo "$*" >> "$TRIAL/definition" ;;
    *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(virsh), 0700); err != nil {
		t.Fatal(err)
	}
	d := managedIslet{uuid: "trial"}
	if err := d.applyAllotment(t.Context(), 512, 1, 0); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "definition"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"cores='1'",
		"setmaxmem trial 524288 --config",
		"setmem trial 524288 --config",
		"memtune trial --config --hard-limit 3670016 --soft-limit 2097152",
	} {
		if !strings.Contains(string(got), want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
}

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
	entry, err := owners.Add(envlist.Identity{Person: "alice", Publisher: "osixia", Islet: "windows", Instance: "dev", Version: "1"}, nil)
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

// Secure Boot of an islet is the person's choice unless its policy imposes
// it, for it or for all, whatever the interface asks (ARCHITECTURE.md 8.5,
// 11.1).
func TestSecureBootOfIslet(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice", Publisher: "osixia", Islet: "debian", Instance: "dev", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &managedIslets{}
	if m.secureBoot(entry.ID, owners, policy.Policy{}, false, false) {
		t.Fatal("on without a choice")
	}
	if !m.secureBoot(entry.ID, owners, policy.Policy{}, true, true) {
		t.Fatal("the choice of the person not followed")
	}
	all := policy.Policy{IsletSecureBoot: &policy.Setting[bool]{Value: true, Imposed: true},
		Islets: map[string]policy.Islet{"dev": {Image: "osixia/debian", SecureBoot: &policy.Setting[bool]{Value: false, Imposed: true}}}}
	if !m.secureBoot(entry.ID, owners, all, false, true) {
		t.Fatal("off against the policy for every islet")
	}
	imposedOff := policy.Policy{Islets: map[string]policy.Islet{"dev": {Image: "osixia/debian", SecureBoot: &policy.Setting[bool]{Value: false, Imposed: true}}}}
	if m.secureBoot(entry.ID, owners, imposedOff, true, true) {
		t.Fatal("on against the policy of the islet")
	}
	proposed := policy.Policy{IsletSecureBoot: &policy.Setting[bool]{Value: true}}
	if !m.secureBoot(entry.ID, owners, proposed, false, false) || m.secureBoot(entry.ID, owners, proposed, false, true) {
		t.Fatal("a proposal must hold only without a choice")
	}
}
