package fwvm

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func hotplugManager(running bool, fail bool) (*Manager, *[]string) {
	var calls []string
	m := &Manager{Config: Config{Name: "fw", Environments: []int{0, 1}}}
	m.Command = func(_ context.Context, path string, args ...string) error {
		calls = append(calls, path+" "+strings.Join(args, " "))
		return nil
	}
	m.Sysctl = func(string, string) error { return nil }
	m.SetLink = func(context.Context, string, bool) error { return nil }
	m.Virsh = func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
		calls = append(calls, "virsh "+strings.Join(args, " ")+" "+string(stdin))
		switch {
		case args[0] == "list" && running:
			return []byte("fw\n"), nil
		case args[0] == "list":
			return nil, nil
		case fail:
			return nil, errors.New("refused")
		}
		return nil, nil
	}
	return m, &calls
}

func TestHotplugRejectsUnknownDomainState(t *testing.T) {
	m, _ := hotplugManager(false, true)
	m.Virsh = func(context.Context, []byte, ...string) ([]byte, error) {
		return nil, errors.New("libvirt unavailable")
	}
	if err := m.AddLink(t.Context(), 5); err == nil || slices.Contains(m.Config.Environments, 5) {
		t.Fatalf("attachment accepted without libvirt: %v, %v", err, m.Config.Environments)
	}
	if err := m.RemoveLink(t.Context(), 1); err == nil || !slices.Contains(m.Config.Environments, 1) {
		t.Fatalf("removal accepted without libvirt: %v, %v", err, m.Config.Environments)
	}
}

// A link added is joined to the tap of its environment, then plugged into
// the running VM, with its own MAC address; removed, it is unplugged and
// its interface goes.
func TestAddAndRemoveLink(t *testing.T) {
	m, calls := hotplugManager(true, false)
	if err := m.AddLink(context.Background(), 5); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Config.Environments, []int{0, 1, 5}) {
		t.Fatalf("environments %v", m.Config.Environments)
	}
	joined, plugged := false, false
	for _, c := range *calls {
		joined = joined || c == "/usr/sbin/tc filter add dev at-env5 ingress matchall action mirred egress redirect dev at-fw5"
		plugged = plugged || strings.HasPrefix(c, "virsh attach-device fw /dev/stdin --live") && strings.Contains(c, EnvironmentMAC(5)) && strings.Contains(c, "at-fw5")
	}
	if !joined || !plugged {
		t.Fatalf("calls %v", *calls)
	}
	if err := m.RemoveLink(context.Background(), 5); err != nil {
		t.Fatal(err)
	}
	last := (*calls)[len(*calls)-1]
	if !slices.Equal(m.Config.Environments, []int{0, 1}) || last != "/usr/sbin/ip link delete dev at-fw5" {
		t.Fatalf("after removal %v, %s", m.Config.Environments, last)
	}
}

// A VM that refuses the plug while it runs leaves the link out; one that
// does not run gets it at its next start; reserved indices are refused.
func TestAddLinkFailures(t *testing.T) {
	m, _ := hotplugManager(true, true)
	if err := m.AddLink(context.Background(), 5); err == nil || slices.Contains(m.Config.Environments, 5) {
		t.Fatalf("plug refused yet kept: %v %v", err, m.Config.Environments)
	}
	m, _ = hotplugManager(false, true)
	if err := m.AddLink(context.Background(), 5); err != nil || !slices.Contains(m.Config.Environments, 5) {
		t.Fatalf("stopped VM: %v %v", err, m.Config.Environments)
	}
	if m.AddLink(context.Background(), HostIndex) == nil || m.AddLink(context.Background(), -1) == nil {
		t.Fatal("reserved index accepted")
	}
}
