package netvm

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The values of the two contracts the agent passes from one to the other
// mean the same.
func TestEnumsMatch(t *testing.T) {
	for _, pair := range []struct {
		vm, agent map[int32]string
		prefixVM  string
		prefix    string
	}{
		{netvmv1.Security_name, agentv1.WifiSecurity_name, "SECURITY_", "WIFI_SECURITY_"},
		{netvmv1.Connectivity_name, agentv1.Connectivity_name, "CONNECTIVITY_", "CONNECTIVITY_"},
		{netvmv1.EnterpriseMethod_name, agentv1.EnterpriseMethod_name, "ENTERPRISE_METHOD_", "ENTERPRISE_METHOD_"},
	} {
		if len(pair.vm) != len(pair.agent) {
			t.Fatalf("%v and %v", pair.vm, pair.agent)
		}
		for n, name := range pair.vm {
			if strings.TrimPrefix(name, pair.prefixVM) != strings.TrimPrefix(pair.agent[n], pair.prefix) {
				t.Errorf("%d: %s and %s", n, name, pair.agent[n])
			}
		}
	}
}

// joined starts a manager followed by a fake VM, which reports networks in
// range.
func joined(t *testing.T, configure ...func(*Manager)) (*Manager, *fakeVM, context.Context) {
	vm := newFakeVM(t)
	go vm.serve()
	m := &Manager{Config: Config{Name: "osixia-atoll-network", Store: filepath.Join(t.TempDir(), "network.pb")},
		Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			return []byte(fmt.Sprintf("<domain><devices><channel type='unix'><source mode='bind' path='%s'/><target type='virtio' name='%s'/></channel></devices></domain>",
				vm.listener.Addr(), Port)), nil
		},
		Command: func(context.Context, string, ...string) error { return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	for _, c := range configure {
		c(m)
	}
	followed := make(chan struct{})
	go func() {
		defer close(followed)
		_ = m.follow(ctx)
	}()
	// Nothing writes in the folder of the store any more when it goes: the
	// end of the VM answers the networks being joined, as in Loop.
	t.Cleanup(func() {
		cancel()
		<-followed
		m.disconnected()
		m.joins.Wait()
	})
	<-vm.configs
	vm.send(inRange(1))
	for deadline := time.Now().Add(5 * time.Second); m.Status() == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no status")
		}
	}
	return m, vm, ctx
}

func TestJoin(t *testing.T) {
	m, vm, ctx := joined(t)
	for name, c := range map[string]struct {
		login *agentv1.WifiLogin
		want  error
	}{
		"personal without password":  {&agentv1.WifiLogin{Ssid: []byte("Maison")}, errNeedsSecret},
		"enterprise without account": {&agentv1.WifiLogin{Ssid: []byte("Bureau"), Password: "secret"}, errNeedsLogin},
		"WEP":                        {&agentv1.WifiLogin{Ssid: []byte("Vieux"), Password: "12345678"}, errUnsupported},
		"out of range":               {&agentv1.WifiLogin{Ssid: []byte("Ailleurs"), Password: "12345678"}, errNotFound},
		"short password":             {&agentv1.WifiLogin{Ssid: []byte("Maison"), Password: "1234"}, errBadPassword},
		"accents past 63 bytes":      {&agentv1.WifiLogin{Ssid: []byte("Maison"), Password: strings.Repeat("é", 32)}, errBadPassword},
	} {
		if err := m.Join(ctx, c.login); err != c.want {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if len(m.Connections()) != 0 {
		t.Fatal("a refused network was saved")
	}
	// A new network is tried; the password refused shows, and the network is
	// forgotten with it.
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Maison"), Password: "correct horse"}); err != nil {
		t.Fatal(err)
	}
	config := <-vm.configs
	if len(config.Connections) != 1 || config.Connections[0].Password != "" || ValidateGiven(config) != nil || config.Connections[0].Security != netvmv1.Security_SECURITY_PERSONAL {
		t.Fatalf("connection: %v", config)
	}
	c := <-vm.commands
	if c.GetConnect().GetConnection() != config.Connections[0].Id {
		t.Fatalf("command: %v", c)
	}
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Result{Result: &netvmv1.Result{Command: c.Id, Failure: netvmv1.Failure_FAILURE_REFUSED}}})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s := m.Snapshot()
		if len(s.Networks) == 5 && !s.Networks[0].Saved && s.Networks[0].Refused && len(s.Saved) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refusal not shown: %v", s)
		}
	}
	if config := <-vm.configs; len(config.Connections) != 0 {
		t.Fatalf("refused password given again: %v", config)
	}
	// Tried again, with its password.
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Maison"), Password: "correct horse"}); err != nil {
		t.Fatal(err)
	}
	config = <-vm.configs
	if c := <-vm.commands; c.GetConnect().GetConnection() != config.Connections[0].Id {
		t.Fatalf("command: %v", c)
	}
	if n := m.Snapshot().Networks[0]; n.Refused || !n.Connecting {
		t.Errorf("joining again: %v", n)
	}
	// The latest search misses it: it stays listed while being joined.
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: &netvmv1.Status{Generation: config.Generation, Wifi: &netvmv1.Wifi{Present: true, Enabled: true}}}})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s := m.Snapshot()
		if len(s.Networks) == 1 && string(s.Networks[0].Ssid) == "Maison" && s.Networks[0].Connecting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("network being joined not kept: %v", s.Networks)
		}
	}
	vm.send(inRange(config.Generation))
	for deadline := time.Now().Add(5 * time.Second); len(m.Status().GetWifi().GetNetworks()) != 5; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("networks not back")
		}
	}
	// An open network needs nothing.
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Gare")}); err != nil {
		t.Fatal(err)
	}
	if config := <-vm.configs; len(config.Connections) != 2 || config.Connections[1].Security != netvmv1.Security_SECURITY_OPEN {
		t.Fatalf("open connection: %v", config)
	}
}

// A network typed by its name (« Autre réseau »), out of range: saved
// all the same, masked as asked; the rules judge it by the protection typed.
func TestJoinOutOfRange(t *testing.T) {
	m, vm, ctx := joined(t, func(m *Manager) { m.Config.Rules.ForbidOpen = true })
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Ailleurs"), Keep: true}); err != ErrForbidden {
		t.Fatalf("open out of range: %v", err)
	}
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Ailleurs"), Password: "correct horse", Hidden: true, Keep: true}); err != nil {
		t.Fatal(err)
	}
	config := <-vm.configs
	if len(config.Connections) != 1 || !config.Connections[0].Hidden || config.Connections[0].Security != netvmv1.Security_SECURITY_PERSONAL {
		t.Fatalf("connection: %v", config)
	}
	c := <-vm.commands
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Result{Result: &netvmv1.Result{Command: c.Id, Failure: netvmv1.Failure_FAILURE_NOT_FOUND}}})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		m.mu.Lock()
		trying := len(m.trying)
		m.mu.Unlock()
		if trying == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("still tried")
		}
	}
	if s := m.Snapshot(); len(s.Saved) != 1 || string(s.Saved[0].Ssid) != "Ailleurs" {
		t.Fatalf("not kept: %v", s.Saved)
	}
}

// inRange is a status of the VM with networks in range.
func inRange(generation uint64) *netvmv1.VmMessage {
	return &netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: &netvmv1.Status{Generation: generation, Wifi: &netvmv1.Wifi{Present: true, Enabled: true, Networks: []*netvmv1.Network{
		{Ssid: []byte("Maison"), Signal: 70, Security: netvmv1.Security_SECURITY_PERSONAL},
		{Ssid: []byte("Gare"), Signal: 40, Security: netvmv1.Security_SECURITY_OPEN},
		{Ssid: []byte("Vieille box"), Signal: 40, Security: netvmv1.Security_SECURITY_PERSONAL, Weak: true},
		{Ssid: []byte("Vieux"), Signal: 40, Security: netvmv1.Security_SECURITY_UNSUPPORTED},
		{Ssid: []byte("Bureau"), Signal: 40, Security: netvmv1.Security_SECURITY_ENTERPRISE},
	}}}}}
}

// The configuration forbids the open networks and those of weak security:
// the page says so, the agent refuses them, and the VM receives neither.
func TestForbiddenNetworks(t *testing.T) {
	m, vm, ctx := joined(t, func(m *Manager) { m.Config.Rules.ForbidOpen, m.Config.Rules.ForbidWeak = true, true })
	byName := map[string]*agentv1.WifiNetwork{}
	for _, n := range m.Snapshot().Networks {
		byName[string(n.Ssid)] = n
	}
	for name, want := range map[string][2]bool{"Gare": {true, true}, "Vieille box": {true, true}, "Maison": {false, false}, "Vieux": {false, true}} {
		if n := byName[name]; n == nil || n.Weak != want[0] || n.Forbidden != want[1] {
			t.Errorf("%s: %v", name, n)
		}
	}
	for _, name := range []string{"Gare", "Vieille box"} {
		if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte(name), Password: "correct horse"}); err != ErrForbidden {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An open network kept from before is not given to the VM, which
	// accepts CCMP only.
	if _, err := m.Save(&netvmv1.Connection{Ssid: []byte("Gare"), Security: netvmv1.Security_SECURITY_OPEN}, false); err != nil {
		t.Fatal(err)
	}
	if c := <-vm.configs; len(c.Connections) != 0 || !c.WeakForbidden || len(m.Connections()) != 1 {
		t.Fatalf("given: %v", c)
	}
}

// A VM that answers with the former configuration well after the last one
// left refused it: it is not starting.
func TestSnapshotTellsARefusedConfiguration(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb")}}
	m.load()
	m.config.Generation = 5
	m.port, m.status = a, &netvmv1.Status{Generation: 4}
	m.configSent = time.Now()
	if s := m.Snapshot(); s.Connected || s.ConfigRefused {
		t.Fatalf("just sent: %v", s)
	}
	m.configSent = time.Now().Add(-2 * refusedAfter)
	if s := m.Snapshot(); s.Connected || !s.ConfigRefused {
		t.Fatalf("refused not told: %v", s)
	}
	m.status.Generation = 5
	if s := m.Snapshot(); !s.Connected || s.ConfigRefused {
		t.Fatalf("applied: %v", s)
	}
}

// Rules changed by the policy while the VM runs: it gets its configuration
// again, without the open network kept and the network adapter on USB, and
// with the test of the portal; one plugged since is turned off too; allowed
// again, the open network comes back.
func TestRulesChangedWhileRunning(t *testing.T) {
	m, vm, ctx := joined(t)
	if _, err := m.Save(&netvmv1.Connection{Ssid: []byte("Gare"), Security: netvmv1.Security_SECURITY_OPEN}, false); err != nil {
		t.Fatal(err)
	}
	if c := <-vm.configs; len(c.Connections) != 1 {
		t.Fatalf("given: %v", c)
	}
	usb := func(macs ...string) *netvmv1.VmMessage {
		s := inRange(0).GetStatus()
		m.mu.Lock()
		s.Generation = m.config.Generation
		m.mu.Unlock()
		for _, mac := range macs {
			s.Ethernet = append(s.Ethernet, &netvmv1.Ethernet{Mac: mac, Enabled: true, Usb: true})
		}
		return &netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: s}}
	}
	vm.send(usb("00:00:5e:00:53:10"))
	for deadline := time.Now().Add(5 * time.Second); len(m.Status().GetEthernet()) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no USB adapter")
		}
	}
	rules := Rules{ForbidOpen: true, ForbidRelayed: true, PortalURL: "http://portail.example/ok", PortalAnswer: "ok"}
	if err := m.SetRules(ctx, rules); err != nil {
		t.Fatal(err)
	}
	c := <-vm.configs
	if len(c.Connections) != 0 || !slices.Contains(c.EthernetDisabled, "00:00:5e:00:53:10") || c.PortalUrl != rules.PortalURL || len(m.Connections()) != 1 {
		t.Fatalf("given: %v", c)
	}
	if err := m.SetEthernet("00:00:5e:00:53:10", true); err != ErrForbidden {
		t.Errorf("forbidden adapter turned on: %v", err)
	}
	vm.send(usb("00:00:5e:00:53:10", "00:00:5e:00:53:11"))
	if c := <-vm.configs; !slices.Contains(c.EthernetDisabled, "00:00:5e:00:53:11") {
		t.Fatalf("adapter plugged since given on: %v", c)
	}
	if err := m.SetRules(ctx, Rules{}); err != nil {
		t.Fatal(err)
	}
	if c := <-vm.configs; len(c.Connections) != 1 || len(c.EthernetDisabled) != 0 || c.PortalUrl != "" {
		t.Fatalf("allowed again: %v", c)
	}
}

// The Wi-Fi and the cables forbidden by the policy while the VM runs: the
// radio off and every card off for the VM, turning them on refused; the
// choice of the person kept for the day they are allowed.
func TestWiFiAndCablesForbidden(t *testing.T) {
	m, vm, ctx := joined(t)
	m.mu.Lock()
	s := inRange(m.config.Generation).GetStatus()
	m.mu.Unlock()
	s.Ethernet = []*netvmv1.Ethernet{{Mac: "00:00:5e:00:53:20", Enabled: true, Carrier: true}}
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: s}})
	for deadline := time.Now().Add(5 * time.Second); len(m.Status().GetEthernet()) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no card")
		}
	}
	if err := m.SetRules(ctx, Rules{ForbidWiFi: true, ForbidCable: true}); err != nil {
		t.Fatal(err)
	}
	if c := <-vm.configs; c.WifiEnabled || !slices.Contains(c.EthernetDisabled, "00:00:5e:00:53:20") {
		t.Fatalf("given: %v", c)
	}
	if m.SetWiFi(true) != ErrNoWiFi || m.SetEthernet("00:00:5e:00:53:20", true) != ErrForbidden || m.Scan(ctx) != ErrNoWiFi {
		t.Fatal("forbidden turned on")
	}
	if e := m.Snapshot().Ethernet[0]; !e.Forbidden || e.Enabled {
		t.Fatalf("card shown %v", e)
	}
	if err := m.SetRules(ctx, Rules{}); err != nil {
		t.Fatal(err)
	}
	if c := <-vm.configs; !c.WifiEnabled || len(c.EthernetDisabled) != 0 {
		t.Fatalf("allowed again: %v", c)
	}
}

func TestPortalCheckUsesNetworkVM(t *testing.T) {
	m, vm, ctx := joined(t)
	if m.PortalDetected() {
		t.Fatal("portal without detection")
	}
	status := inRange(1)
	status.GetStatus().Connectivity = netvmv1.Connectivity_CONNECTIVITY_PORTAL
	vm.send(status)
	done := make(chan struct{})
	go func() { m.CheckConnectivity(ctx); close(done) }()
	select {
	case cmd := <-vm.commands:
		if cmd.GetCheckConnectivity() == nil {
			t.Fatalf("unexpected command: %v", cmd)
		}
		vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Result{Result: &netvmv1.Result{Command: cmd.Id}}})
	case <-ctx.Done():
		t.Fatal("no check in the network VM")
	}
	<-done
	if !m.PortalDetected() || m.PortalPending() {
		t.Fatal("missing portal")
	}
	// A new rule: the portal pends until the VM answers it, then the
	// status of the new generation decides.
	if err := m.SetRules(ctx, Rules{ForbidOpen: true}); err != nil {
		t.Fatal(err)
	}
	c := <-vm.configs
	if m.PortalDetected() || !m.PortalPending() {
		t.Fatal("the portal did not pend for the new configuration")
	}
	gone := inRange(c.Generation)
	vm.send(gone)
	for deadline := time.Now().Add(5 * time.Second); m.PortalPending(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("still pending after the status of the new generation")
		}
	}
	if m.PortalDetected() {
		t.Fatal("portal after the VM reported none")
	}
	status = inRange(c.Generation)
	status.GetStatus().Connectivity = netvmv1.Connectivity_CONNECTIVITY_PORTAL
	vm.send(status)
	for deadline := time.Now().Add(5 * time.Second); !m.PortalDetected(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("missing portal")
		}
	}
	m.disconnected()
	if m.PortalDetected() || m.PortalPending() {
		t.Fatal("portal after losing the VM")
	}
}
