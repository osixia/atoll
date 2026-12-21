package netvm

import (
	"testing"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A network that accepts the password but gives no address is kept, and
// says so; a fixed address then goes to the VM with it, and the network is
// joined again; back to the automatic, it leaves.
func TestWiFiFixedAddress(t *testing.T) {
	m, vm, ctx := joined(t)
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Maison"), Password: "correct horse"}); err != nil {
		t.Fatal(err)
	}
	<-vm.configs
	c := <-vm.commands
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Result{Result: &netvmv1.Result{Command: c.Id, Failure: netvmv1.Failure_FAILURE_NO_ADDRESS}}})
	maison := func() *agentv1.WifiNetwork {
		for _, n := range m.Snapshot().Networks {
			if string(n.Ssid) == "Maison" {
				return n
			}
		}
		return nil
	}
	for deadline := time.Now().Add(5 * time.Second); !maison().GetNoAddress(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no address not told: %v", maison())
		}
	}
	if n := maison(); !n.Saved || n.Failed || n.Refused {
		t.Fatalf("network not kept: %v", n)
	}
	for name, w := range map[string]*agentv1.WiredSettings{
		"bad address":  {Address: &agentv1.WiredAddress{Address: "192.168.1.300", Mask: "24"}},
		"an account":   {Enterprise: &agentv1.EnterpriseLogin{Identity: "a"}},
		"both or none": {},
	} {
		if err := m.ConfigureWiFi(ctx, []byte("Maison"), w); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := m.ConfigureWiFi(ctx, []byte("Ailleurs"), &agentv1.WiredSettings{Automatic: true}); err != errNotFound {
		t.Fatalf("unknown network: %v", err)
	}
	if err := m.ConfigureWiFi(ctx, []byte("Maison"), &agentv1.WiredSettings{Address: &agentv1.WiredAddress{Address: "192.168.1.20", Mask: "/24"}}); err != nil {
		t.Fatal(err)
	}
	for config := range vm.configs {
		if n := byName(config, "Maison"); n != nil && n.Address != nil {
			if n.Address.Address != "192.168.1.20/24" || n.Address.Gateway != "192.168.1.1" || n.Password != "" || len(n.Secret) != MarkSize {
				t.Fatalf("given: %v", n)
			}
			break
		}
	}
	if c := <-vm.commands; c.GetConnect() == nil {
		t.Fatalf("not joined again: %v", c)
	}
	if n := maison(); n.NoAddress || n.Address.GetAddress() != "192.168.1.20" {
		t.Fatalf("shown: %v", n)
	}
	if err := m.ConfigureWiFi(ctx, []byte("Maison"), &agentv1.WiredSettings{Automatic: true}); err != nil {
		t.Fatal(err)
	}
	for config := range vm.configs {
		if n := byName(config, "Maison"); n != nil && n.Address == nil {
			break
		}
	}
}
