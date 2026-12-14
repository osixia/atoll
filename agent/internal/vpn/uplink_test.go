package vpn

import (
	"strings"
	"testing"
)

// With the network VM, the host routes nothing and takes, from its link to
// the firewall VM, only the answers to its own traffic.
func TestUplinkRulesWithTheNetworkVM(t *testing.T) {
	rules := uplinkRules(true, true, nil)
	for _, absent := range []string{"masquerade", `iifname "at-fwu" ip saddr`, "at-nvh"} {
		if strings.Contains(rules, absent) {
			t.Errorf("%q with the network VM:\n%s", absent, rules)
		}
	}
	for _, want := range []string{
		`input iifname "at-fwh" ct state established,related accept`,
		`input iifname "at-nv*" drop`, `forward iifname "at-nv*" drop`, `forward oifname "at-nv*" drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q:\n%s", want, rules)
		}
	}
	if !strings.Contains(uplinkRules(true, false, nil), "masquerade") {
		t.Error("without the network VM, the host masks the uplink")
	}
}

// Behind the firewall VM, the host uses that link alone: the last rules drop,
// the chains keeping the policy accept, or the next rules would not undo them.
func TestUplinkRulesSecondBarrier(t *testing.T) {
	rules := uplinkRules(true, true, []string{"docker0", "br-*"})
	for _, want := range []string{
		`output oifname "at-fwh" accept`, `output meta oif lo accept`, `input meta iif lo accept`,
		`output oifname "docker0" accept`, `input iifname "br-*" accept`,
		`output drop`, `input drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q:\n%s", want, rules)
		}
	}
	if strings.Index(rules, `output oifname "at-fwh" accept`) > strings.Index(rules, `add rule inet osixia-atoll output drop`) {
		t.Errorf("dropped first:\n%s", rules)
	}
	if strings.Contains(rules, "policy drop") {
		t.Errorf("a policy drop would stay after the table is flushed:\n%s", rules)
	}
	// The computer keeping its cards, no barrier: it goes out by them.
	for _, open := range []string{uplinkRules(true, false, nil), uplinkRules(false, false, []string{"docker0"})} {
		if strings.Contains(open, "add rule inet osixia-atoll output") || strings.Contains(open, "input drop") {
			t.Errorf("a barrier while the computer keeps its cards:\n%s", open)
		}
	}
}

func TestParseExtraLinks(t *testing.T) {
	if links, err := ParseExtraLinks("docker0,br-*,veth*"); err != nil || len(links) != 3 {
		t.Fatal(links, err)
	}
	if links, err := ParseExtraLinks(""); err != nil || links != nil {
		t.Fatal(links, err)
	}
	for _, s := range []string{"at-fwh", "at-*", "*", "wl\"o1", "a,,b", "eth0 accept"} {
		if _, err := ParseExtraLinks(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
