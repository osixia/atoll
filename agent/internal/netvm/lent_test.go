package netvm

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// lentManager is relayManager without relayed card, whose virsh is noted.
func lentManager(t *testing.T, forbid bool) (*Manager, *[]string, *[]string, map[string]string) {
	m, commands, files := relayManager(t, forbid)
	m.Config.Relayed = nil
	m.Config.Name = "osixia-atoll-network"
	lentConf = filepath.Join(t.TempDir(), "lent.conf")
	var virsh []string
	m.Virsh = func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
		virsh = append(virsh, strings.Join(args, " ")+" "+string(stdin))
		return nil, nil
	}
	m.Cable = func(string) bool { return true }
	return m, commands, &virsh, files
}

// The cable of a dock lent: kept from NetworkManager before it appears,
// relayed without address nor IPv6 to a link added to the running VM, in its
// definition at its next start, then removed.
func TestLentCard(t *testing.T) {
	ctx := context.Background()
	m, commands, virsh, files := lentManager(t, false)
	if err := m.PrepareLent(ctx); err != nil || !strings.Contains(files[lentConf], "unmanaged-devices+=driver:cdc_ncm;") {
		t.Fatalf("configuration of NetworkManager: %q, %v", files[lentConf], err)
	}
	if err := m.AddLent(ctx, "enx001122", "02:00:5E:00:53:02"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"nmcli device set enx001122 managed no",
		"/proc/sys/net/ipv6/conf/enx001122/disable_ipv6=1",
		"ip address flush dev enx001122",
		"tc filter add dev enx001122 ingress matchall action mirred egress redirect dev at-nvr64",
		"tc filter add dev at-nvr64 ingress matchall action mirred egress redirect dev enx001122",
	} {
		if !slices.Contains(*commands, want) {
			t.Fatalf("missing %q in %q", want, *commands)
		}
	}
	if len(*virsh) != 1 || !strings.HasPrefix((*virsh)[0], "attach-device osixia-atoll-network /dev/stdin --live ") ||
		!strings.Contains((*virsh)[0], "<mac address='02:00:5e:00:53:02'/><target dev='at-nvr64' managed='no'/>") || !strings.Contains((*virsh)[0], "<link state='up'/>") {
		t.Fatalf("virsh: %q", *virsh)
	}
	m.mu.Lock()
	relayed, forbidden := m.relayed("02:00:5e:00:53:02")
	m.mu.Unlock()
	if !relayed || forbidden {
		t.Fatalf("relayed %v, forbidden %v", relayed, forbidden)
	}
	config := m.Config
	config.Lent = m.lentCards()
	if !strings.Contains(DomainXML(config), "<target dev='at-nvr64' managed='no'/>") {
		t.Fatal("a card lent left out of the definition of the VM")
	}
	m.RemoveLent(ctx, "enx001122")
	if !strings.HasPrefix((*virsh)[1], "detach-device osixia-atoll-network /dev/stdin --live ") || !slices.Contains(*commands, "ip link delete dev at-nvr64") {
		t.Fatalf("removed: %q %q", *virsh, *commands)
	}
	if len(m.lentCards()) != 0 {
		t.Fatal("a card lent kept")
	}
}

// Forbidden as the relayed cards are, the card stays down, joined to
// nothing, and its link down.
func TestLentCardForbidden(t *testing.T) {
	m, commands, virsh, _ := lentManager(t, true)
	if err := m.AddLent(context.Background(), "enx001122", "02:00:5e:00:53:02"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*commands, "ip link set dev enx001122 down") || slices.ContainsFunc(*commands, func(c string) bool { return strings.HasPrefix(c, "tc filter add dev enx001122") }) {
		t.Fatalf("commands %q", *commands)
	}
	if !strings.Contains((*virsh)[0], "<link state='down'/>") {
		t.Fatalf("virsh %q", *virsh)
	}
	if err := m.AddLent(context.Background(), "bad name!", "02:00:5e:00:53:02"); err == nil {
		t.Fatal("bad card name accepted")
	}
}
