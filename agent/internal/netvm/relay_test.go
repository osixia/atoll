package netvm

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
)

// The configuration of NetworkManager of the computer running the tests is
// never touched.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "netvm")
	if err != nil {
		panic(err)
	}
	relayConf = filepath.Join(dir, "relay.conf")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestRelayOf(t *testing.T) {
	sysfs := t.TempDir()
	p, _ := sysvm.ParsePCI("0000:00:1f.6", "card")
	if _, err := RelayOf(sysfs, p[0]); err == nil {
		t.Fatal("card without interface accepted")
	}
	for path, content := range map[string]string{
		"bus/pci/devices/0000:00:1f.6/net/eno2/.keep": "",
		"class/net/eno2/address":                      "00:00:5E:00:53:01\n",
	} {
		if err := os.MkdirAll(filepath.Join(sysfs, filepath.Dir(path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sysfs, path), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := RelayOf(sysfs, p[0])
	if err != nil || r != (Relay{Card: "eno2", MAC: "00:00:5e:00:53:01"}) {
		t.Fatal(r, err)
	}
}

func relayManager(t *testing.T, forbid bool) (*Manager, *[]string, map[string]string) {
	relayConf = filepath.Join(t.TempDir(), "relay.conf")
	var commands []string
	files := map[string]string{}
	m := &Manager{Config: Config{Relayed: []Relay{{Card: "eno2", MAC: "00:00:5e:00:53:01"}}, Rules: Rules{ForbidRelayed: forbid}},
		Command: func(_ context.Context, path string, args ...string) error {
			commands = append(commands, filepath.Base(path)+" "+strings.Join(args, " "))
			if args[0] == "link" && args[1] == "show" {
				return os.ErrNotExist
			}
			return nil
		},
		Sysctl: func(path, value string) error {
			commands = append(commands, path+"="+value)
			return nil
		},
		WriteFile: func(path string, data []byte) error {
			files[path] = string(data)
			return os.WriteFile(path, data, 0o644)
		}}
	return m, &commands, files
}

func TestRelayLinksJoinTheCardToTheVM(t *testing.T) {
	m, commands, files := relayManager(t, false)
	if err := m.Links(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files[relayConf], "unmanaged-devices+=interface-name:eno2\n") {
		t.Errorf("configuration of NetworkManager: %q", files[relayConf])
	}
	want := []string{"nmcli device set eno2 managed no", "/proc/sys/net/ipv6/conf/eno2/disable_ipv6=1", "ip address flush dev eno2",
		"ip tuntap add dev at-nvr0 mode tap user 0", "ip link set dev eno2 up",
		"tc filter add dev eno2 ingress matchall action mirred egress redirect dev at-nvr0",
		"tc filter add dev at-nvr0 ingress matchall action mirred egress redirect dev eno2"}
	for _, w := range want {
		if !slices.Contains(*commands, w) {
			t.Errorf("no %q in %q", w, *commands)
		}
	}
	// The card leaves NetworkManager and the IP stack of the host before
	// any frame of it is joined.
	if slices.Index(*commands, want[0]) > slices.Index(*commands, want[5]) || slices.Index(*commands, want[2]) > slices.Index(*commands, want[5]) {
		t.Errorf("joined before being taken from the host: %q", *commands)
	}
	if d := DomainXML(m.Config); !strings.Contains(d, "<mac address='00:00:5e:00:53:01'/><target dev='at-nvr0' managed='no'/>") {
		t.Errorf("definition without the relayed card:\n%s", d)
	}
}

func TestForbiddenRelayStaysOff(t *testing.T) {
	m, commands, _ := relayManager(t, true)
	if err := m.Links(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*commands, "ip link set dev eno2 down") || slices.ContainsFunc(*commands, func(c string) bool { return strings.HasPrefix(c, "tc filter add dev eno2") }) {
		t.Errorf("forbidden card joined: %q", *commands)
	}
	if err := m.SetEthernet("00:00:5e:00:53:01", true); err != ErrForbidden {
		t.Errorf("forbidden card turned on: %v", err)
	}
	m.Config.Store = filepath.Join(t.TempDir(), "network.pb")
	m.mu.Lock()
	m.load()
	c := m.config
	m.status = &netvmv1.Status{Generation: m.config.Generation, Ethernet: []*netvmv1.Ethernet{{Mac: "00:00:5e:00:53:01", Carrier: true, Enabled: true, Connected: true}}}
	m.mu.Unlock()
	given := m.given(c)
	if !slices.Contains(given.EthernetDisabled, "00:00:5e:00:53:01") {
		t.Errorf("forbidden card given on: %v", given.EthernetDisabled)
	}
	if e := m.Snapshot().Ethernet[0]; !e.Relayed || !e.Forbidden || e.Enabled || e.Connected {
		t.Errorf("forbidden card shown as %v", e)
	}
}

func TestUnrelayGivesTheCardBack(t *testing.T) {
	m, _, _ := relayManager(t, false)
	if err := m.Links(context.Background()); err != nil {
		t.Fatal(err)
	}
	var commands []string
	RemoveLinks(context.Background(), func(_ context.Context, path string, args ...string) error {
		commands = append(commands, filepath.Base(path)+" "+strings.Join(args, " "))
		return nil
	})
	for _, w := range []string{"tc qdisc del dev eno2 ingress", "nmcli general reload conf", "nmcli device set eno2 managed yes"} {
		if !slices.Contains(commands, w) {
			t.Errorf("no %q in %q", w, commands)
		}
	}
	if _, err := os.Stat(relayConf); !os.IsNotExist(err) {
		t.Errorf("configuration of NetworkManager kept: %v", err)
	}
	// A list altered by hand gives back only what it names as cards.
	if err := os.WriteFile(relayConf, []byte("[keyfile]\nunmanaged-devices+=interface-name:eno2;mac:00:11:22:33:44:55\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cards, err := relayedCards(relayConf); err == nil || !slices.Equal(cards, []string{"eno2"}) {
		t.Errorf("relayed cards %q, %v", cards, err)
	}
}

// The driver of a USB card runs in the network VM, reached through the USB
// VM. It must not be described as a network driver running on the host.
func TestUSBCardIsNotAHostRelay(t *testing.T) {
	m, _, _ := relayManager(t, false)
	m.Config.Store = filepath.Join(t.TempDir(), "network.pb")
	m.load()
	m.status = &netvmv1.Status{Generation: m.config.Generation, Ethernet: []*netvmv1.Ethernet{
		{Mac: "00:00:5e:00:53:02", Usb: true, Enabled: true, Connected: true},
		{Mac: "00:00:5e:00:53:01", Enabled: true, Connected: true},
	}}
	cards := m.Snapshot().Ethernet
	if !cards[0].Usb || cards[0].Relayed || !cards[0].Enabled || !cards[0].Connected {
		t.Fatalf("USB card described incorrectly: %v", cards[0])
	}
	if !cards[1].Relayed || cards[1].Usb {
		t.Fatalf("host relay no longer distinguished: %v", cards[1])
	}
}
