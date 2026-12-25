package netvm

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/frame"
)

func TestDomainXML(t *testing.T) {
	cards, _ := sysvm.ParsePCI("0000:00:14.3", "network card")
	definition := DomainXML(Config{Name: "osixia-atoll-network", Kernel: "/img/vmlinuz", Initramfs: "/img/a&b.cpio", Console: "/log/c.log", MemoryMiB: 256, Cards: cards})
	var d struct{}
	if err := xml.Unmarshal([]byte(definition), &d); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a&amp;b.cpio", "<address domain='0x0000' bus='0x00' slot='0x14' function='0x3'/>", "managed='yes'",
		"<mac address='" + FirewallMAC + "'/><target dev='" + FirewallTap + "' managed='no'/>",
		"name='" + Port + "'", "<on_reboot>destroy</on_reboot>"} {
		if !strings.Contains(definition, want) {
			t.Errorf("definition without %s:\n%s", want, definition)
		}
	}
}

// The link to the firewall VM, without address: the computer goes out
// behind the firewall VM, never by a link of its own to this VM.
func TestLinks(t *testing.T) {
	var commands []string
	m := &Manager{Command: func(_ context.Context, path string, args ...string) error {
		commands = append(commands, filepath.Base(path)+" "+strings.Join(args, " "))
		if args[0] == "link" && args[1] == "show" {
			return os.ErrNotExist
		}
		return nil
	}, Sysctl: func(path, value string) error {
		commands = append(commands, path+"="+value)
		return nil
	}}
	if err := m.Links(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip tuntap add dev at-nvf mode tap user 0", "/proc/sys/net/ipv6/conf/at-nvf/disable_ipv6=1", "ip address flush dev at-nvf"} {
		if !slices.Contains(commands, want) {
			t.Errorf("no %q in %q", want, commands)
		}
	}
	for _, c := range commands {
		if strings.Contains(c, "at-nvh") || strings.Contains(c, "route") {
			t.Errorf("%q", c)
		}
	}
}

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent", "network.pb")
	if _, err := readStore(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := writeStore(path, config()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("store: %v %v", info, err)
	}
	c, err := readStore(path)
	if err != nil || len(c.Connections) != 3 || c.Connections[0].Password != "correct horse" {
		t.Fatal(c, err)
	}
	// A store altered by hand is not trusted: no network rather than a
	// configuration the VM would refuse.
	if err := os.WriteFile(path, []byte{0x0a, 0x02, 0xff, 0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStore(path); err == nil {
		t.Fatal("invalid store read")
	}
}

func TestImportHost(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"Maison.nmconnection":  "[connection]\nid=Maison\ntype=wifi\n\n[wifi]\nmode=infrastructure\nssid=Maison\n\n[wifi-security]\nkey-mgmt=sae\npsk=correct horse\n",
		"Gare.nmconnection":    "[connection]\ntype=wifi\n[wifi]\nssid=Gare\nhidden=true\n",
		"Octets.nmconnection":  "[connection]\ntype=wifi\n[wifi]\nssid=77;105;255;\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=12345678\n",
		"Bureau.nmconnection":  "[connection]\ntype=wifi\n[wifi]\nssid=Bureau\n[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=peap;\n",
		"Agent.nmconnection":   "[connection]\ntype=wifi\n[wifi]\nssid=Agent\n[wifi-security]\nkey-mgmt=wpa-psk\npsk-flags=1\n",
		"Câble.nmconnection":   "[connection]\ntype=ethernet\n",
		"Point.nmconnection":   "[connection]\ntype=wifi\n[wifi]\nmode=ap\nssid=Point\n",
		"Ailleurs.nmconnexion": "[connection]\ntype=wifi\n[wifi]\nssid=Ailleurs\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]*netvmv1.Connection{}
	for _, n := range importHost(dir) {
		got[string(n.Ssid)] = n
	}
	if len(got) != 3 {
		t.Fatalf("%d networks taken over: %v", len(got), got)
	}
	if n := got["Maison"]; n == nil || n.Security != netvmv1.Security_SECURITY_PERSONAL || n.Password != "correct horse" || n.Wpa3 || !vpnvm.ValidID(n.Id) {
		t.Errorf("Maison: %v", n)
	}
	if n := got["Gare"]; n == nil || n.Security != netvmv1.Security_SECURITY_OPEN || !n.Hidden {
		t.Errorf("Gare: %v", n)
	}
	if n := got["Mi\xff"]; n == nil || n.Wpa3 {
		t.Errorf("SSID in bytes: %v", n)
	}
}

// fakeVM stands for the agent of the VM on the socket of its port.
type fakeVM struct {
	t        *testing.T
	listener net.Listener
	conn     net.Conn
	configs  chan *netvmv1.Config
	commands chan *netvmv1.Command
	secrets  chan *netvmv1.Secret
	signed   chan *netvmv1.Signature
	write    sync.Mutex
}

func newFakeVM(t *testing.T) *fakeVM {
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "port"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return &fakeVM{t: t, listener: l, configs: make(chan *netvmv1.Config, 10), commands: make(chan *netvmv1.Command, 10), secrets: make(chan *netvmv1.Secret, 10), signed: make(chan *netvmv1.Signature, 10)}
}

func (v *fakeVM) serve() {
	c, err := v.listener.Accept()
	if err != nil {
		return
	}
	v.conn = c
	v.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Hello{Hello: &netvmv1.Hello{Kernel: "7.0.0"}}})
	for {
		var m netvmv1.HostMessage
		if err := frame.Read(c, &m, MaxFrame, nil); err != nil {
			return
		}
		switch b := m.Body.(type) {
		case *netvmv1.HostMessage_Config:
			v.configs <- b.Config
		case *netvmv1.HostMessage_Command:
			v.commands <- b.Command
		case *netvmv1.HostMessage_Secret:
			v.secrets <- b.Secret
		case *netvmv1.HostMessage_Signature:
			v.signed <- b.Signature
		}
	}
}

func (v *fakeVM) send(m *netvmv1.VmMessage) {
	v.write.Lock()
	defer v.write.Unlock()
	if err := frame.Write(v.conn, m, MaxFrame); err != nil {
		v.t.Error(err)
	}
}

func TestManagerGivesTheConnectionsAndFollowsTheVM(t *testing.T) {
	vm := newFakeVM(t)
	go vm.serve()
	store := filepath.Join(t.TempDir(), "network.pb")
	var mu sync.Mutex
	var commands []string
	m := &Manager{Config: Config{Name: "osixia-atoll-network", Store: store},
		Prepare: func(context.Context, sysvm.Account) error { return nil },
		Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			if args[0] == "dumpxml" {
				return []byte(fmt.Sprintf("<domain><devices><channel type='unix'><source mode='bind' path='%s'/><target type='virtio' name='%s'/></channel></devices></domain>",
					vm.listener.Addr(), Port)), nil
			}
			return nil, nil
		},
		Command: func(_ context.Context, path string, args ...string) error {
			mu.Lock()
			defer mu.Unlock()
			commands = append(commands, filepath.Base(path)+" "+strings.Join(args, " "))
			return nil
		}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	followed := make(chan error, 1)
	go func() { followed <- m.follow(ctx) }()
	first := <-vm.configs
	if first.Generation != 1 || len(first.Connections) != 0 {
		t.Fatalf("first configuration: %v", first)
	}
	// A network saved is given to the VM at once, and kept.
	id, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "correct horse"}, false)
	if err != nil {
		t.Fatal(err)
	}
	second := <-vm.configs
	if second.Generation != 2 || len(second.Connections) != 1 || second.Connections[0].Id != id {
		t.Fatalf("second configuration: %v", second)
	}
	if stored, err := readAll(store); err != nil || len(stored.Connections) != 1 {
		t.Fatal(stored, err)
	}
	// The network offers WPA3: nothing kept, anyone may broadcast it.
	// Joined by it: kept for the next start.
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: &netvmv1.Status{Generation: 2,
		Wifi:   &netvmv1.Wifi{Present: true, Enabled: true, Networks: []*netvmv1.Network{{Ssid: []byte("Maison"), Signal: 70, Security: netvmv1.Security_SECURITY_PERSONAL, Wpa3: true}}},
		Active: &netvmv1.Active{Connection: id, State: netvmv1.ActiveState_ACTIVE_STATE_CONNECTED, Wpa3: true},
		Uplink: &netvmv1.Uplink{Address: "192.168.1.20/24", Gateway: "192.168.1.1", Resolvers: []string{"192.168.1.1"}}}}})
	third := <-vm.configs
	if third.Generation != 3 || !third.Connections[0].Wpa3 {
		t.Fatalf("WPA3 not kept: %v", third)
	}
	if !slices.Equal(m.Connections()[0].Ssid, []byte("Maison")) || m.Connections()[0].Password != "" {
		t.Fatal("connections listed with their secrets")
	}
	// The VM gets the secret of the network in range when it asks for it.
	if third.Connections[0].Password != "" {
		t.Fatalf("secret given with the configuration: %v", third)
	}
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SecretRequest{SecretRequest: &netvmv1.SecretRequest{Id: 1, Connection: id}}})
	if s := <-vm.secrets; s.Refused || s.Request != 1 || s.Password != "correct horse" || ValidateSecret(s, third.Connections[0]) != nil {
		t.Fatalf("secret: %v", s)
	}
	// The resolvers of the network go to the plan of the firewall VM, which
	// the computer asks; the names it kept are forgotten.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		mu.Lock()
		done := slices.Contains(commands, "resolvectl flush-caches")
		mu.Unlock()
		if resolvers, _ := m.Upstream(); done && slices.Equal(resolvers, []string{"192.168.1.1"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("resolvers not given: %q", commands)
		}
	}
	mu.Lock()
	for _, c := range commands {
		if strings.HasPrefix(c, "resolvectl dns") || strings.HasPrefix(c, "resolvectl domain") {
			t.Errorf("%q: the computer asks the firewall VM", c)
		}
	}
	mu.Unlock()
	// A command waits for its result.
	result := make(chan netvmv1.Failure, 1)
	go func() {
		f, err := m.Run(ctx, func(c *netvmv1.Command) {
			c.Action = &netvmv1.Command_Connect{Connect: &netvmv1.Connect{Connection: id}}
		})
		if err != nil {
			t.Error(err)
		}
		result <- f
	}()
	c := <-vm.commands
	if c.GetConnect().GetConnection() != id {
		t.Fatalf("command: %v", c)
	}
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Result{Result: &netvmv1.Result{Command: c.Id, Failure: netvmv1.Failure_FAILURE_REFUSED}}})
	if f := <-result; f != netvmv1.Failure_FAILURE_REFUSED {
		t.Fatalf("result: %v", f)
	}
	// A message the contract refuses ends the connection.
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: &netvmv1.Status{Uplink: &netvmv1.Uplink{Address: "box"}}}})
	if err := <-followed; err == nil {
		t.Fatal("invalid status accepted")
	}
}

func TestForgetAndSaveKeepTheIdentifier(t *testing.T) {
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb")}}
	first, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "correct horse"}, false)
	if err != nil {
		t.Fatal(err)
	}
	// A new password for the same network keeps its connection.
	again, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "battery staple"}, false)
	if err != nil || again != first || len(m.Connections()) != 1 {
		t.Fatal(again, err)
	}
	if _, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "short"}, false); err == nil {
		t.Fatal("invalid password kept")
	}
	if err := m.Forget(first); err != nil || len(m.Connections()) != 0 {
		t.Fatal(err)
	}
	if err := m.Forget(first); err == nil {
		t.Fatal("unknown connection forgotten")
	}
}

// The links leave with the VM; one already gone is not deleted.
func TestRemoveLinks(t *testing.T) {
	for _, present := range []bool{true, false} {
		var commands []string
		RemoveLinks(context.Background(), func(_ context.Context, path string, args ...string) error {
			commands = append(commands, strings.Join(args, " "))
			if !present && args[0] == "link" && args[1] == "show" && args[3] == FirewallTap {
				return os.ErrNotExist
			}
			return nil
		})
		if slices.Contains(commands, "link delete dev at-nvf") != present {
			t.Fatalf("present %v: %q", present, commands)
		}
	}
}

// A password tried is kept only once the network accepts it: refused, the
// new network is forgotten, a saved one gets its former password back.
func TestTriedPasswordKeptOnlyIfAccepted(t *testing.T) {
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb")}}
	saved, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "correct horse"}, false)
	if err != nil {
		t.Fatal(err)
	}
	stored := func() map[string]string {
		c, err := readAll(m.Config.Store)
		if err != nil {
			t.Fatal(err)
		}
		passwords := map[string]string{}
		for _, n := range c.Connections {
			passwords[string(n.Ssid)] = n.Password
		}
		return passwords
	}
	// A wrong password for the saved network, and a new network.
	if _, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "wrong horse"}, true); err != nil {
		t.Fatal(err)
	}
	fresh, err := m.Save(&netvmv1.Connection{Ssid: []byte("Gare"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "wrong train"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if p := stored(); p["Maison"] != "correct horse" || p["Gare"] != "" {
		t.Fatalf("tried passwords stored: %v", p)
	}
	m.Revert(saved)
	m.Revert(fresh)
	if p := stored(); p["Maison"] != "correct horse" || len(p) != 1 {
		t.Fatalf("after the refusals: %v", p)
	}
	if n := m.Connections(); len(n) != 1 {
		t.Fatalf("connections given to the VM: %v", n)
	}
	// Accepted, it is kept.
	again, err := m.Save(&netvmv1.Connection{Ssid: []byte("Gare"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "right train"}, true)
	if err != nil {
		t.Fatal(err)
	}
	m.Confirm(again)
	if p := stored(); p["Gare"] != "right train" {
		t.Fatalf("accepted password not stored: %v", p)
	}
}

func TestStopBeforeRemovingLinks(t *testing.T) {
	active, deleted := true, false
	m := &Manager{Config: Config{Name: "network"}, Virsh: func(ctx context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "list" && active {
			return []byte("network\n"), nil
		}
		return nil, nil
	}, Command: func(_ context.Context, _ string, args ...string) error {
		if args[0] == "link" && args[1] == "delete" {
			deleted = true
		}
		return nil
	}}
	if err := m.Stop(t.Context()); err == nil || deleted {
		t.Fatalf("active network VM: %v deleted=%v", err, deleted)
	}
	active = false
	if err := m.Stop(t.Context()); err != nil || !deleted {
		t.Fatalf("retry: %v deleted=%v", err, deleted)
	}
}
