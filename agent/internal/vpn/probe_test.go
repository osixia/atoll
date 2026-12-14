package vpn

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// The probe goes to the VM with the tunnel, and its answer is shown only
// while the tunnel is up.
func TestProbeInTheVM(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}, probes: map[string]vpnvmv1.Probe{}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.ProbeUrl = "https://intranet.example:8443/health"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if got := vm.config.Tunnels[0].Probe; got != v.ProbeUrl {
		t.Fatalf("probe given to the VM: %q", got)
	}
	vm.probes[v.Id] = vpnvmv1.Probe_PROBE_REACHABLE
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if v.Probe != "" {
		t.Fatalf("probe %q before the handshake", v.Probe)
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	for result, want := range map[vpnvmv1.Probe]string{
		vpnvmv1.Probe_PROBE_REACHABLE:   "reachable",
		vpnvmv1.Probe_PROBE_UNREACHABLE: "unreachable",
		vpnvmv1.Probe_PROBE_UNSPECIFIED: "",
	} {
		// Each result alone, without an answer just before (TestProbeGrace).
		vm.probes[v.Id], l.reached = result, nil
		if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil {
			t.Fatal(err)
		}
		if v.Link != "on" || v.Probe != want {
			t.Fatalf("link %s, probe %q, want %q", v.Link, v.Probe, want)
		}
	}
	// Without an address of its own, an answer of the VM is not shown.
	v.ProbeUrl = ""
	vm.probes[v.Id] = vpnvmv1.Probe_PROBE_REACHABLE
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if v.Probe != "" {
		t.Fatalf("probe %q without address", v.Probe)
	}
}

func TestValidateProbe(t *testing.T) {
	for url, ok := range map[string]bool{
		"":                                     true,
		"https://intranet.example/health":      true,
		"http://10.250.20.1:8080/?check=yes":   true,
		"ftp://intranet.example":               false,
		"https://user:secret@intranet.example": false,
		"https://intranet.example/#top":        false,
		"https://[fd00::1]/":                   false,
		"https://bad_name.example/":            false,
		"intranet.example":                     false,
	} {
		v := testVPN()
		v.ProbeUrl = url
		if err := Validate(v); (err == nil) != ok {
			t.Errorf("Validate(%q) = %v", url, err)
		}
	}
}

// The key of the server of an https page answering through the tunnel is
// learned, and replaced by another one there, a certificate renewed; an
// http page has none.
func TestProbeKeyLearned(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}, probes: map[string]vpnvmv1.Probe{}, keys: map[string][]byte{}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.ProbeUrl, v.ProbeText = "https://intranet.example/", "Intranet"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	vpns := []*agentv1.Vpn{v}
	if err := l.Apply(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	if got := vm.config.Tunnels[0].ProbeText; got != "Intranet" {
		t.Fatalf("text given to the VM: %q", got)
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	vm.probes[v.Id] = vpnvmv1.Probe_PROBE_REACHABLE
	for _, b := range []byte{1, 2} {
		vm.keys[v.Id] = bytes.Repeat([]byte{b}, 32)
		if err := l.Refresh(context.Background(), vpns); err != nil {
			t.Fatal(err)
		}
		if v.ProbeKey != strings.Repeat(fmt.Sprintf("%02x", b), 32) {
			t.Fatalf("key %q", v.ProbeKey)
		}
		if err := Validate(v); err != nil {
			t.Fatal(err)
		}
	}
	// Unreachable, the key stays.
	vm.probes[v.Id], vm.keys[v.Id] = vpnvmv1.Probe_PROBE_UNREACHABLE, nil
	if err := l.Refresh(context.Background(), vpns); err != nil || v.ProbeKey == "" {
		t.Fatalf("key %q, %v", v.ProbeKey, err)
	}
	v.ProbeUrl, v.ProbeKey = "http://intranet.example/", ""
	vm.probes[v.Id], vm.keys[v.Id] = vpnvmv1.Probe_PROBE_REACHABLE, bytes.Repeat([]byte{3}, 32)
	if err := l.Refresh(context.Background(), vpns); err != nil || v.ProbeKey != "" {
		t.Fatalf("http: key %q, %v", v.ProbeKey, err)
	}
}

// The key is never taken from the interface, and goes with its page.
func TestProbeKeyNotGiven(t *testing.T) {
	s := testService(t, AllRights)
	p := testPlace()
	p.ProbeUrl = "https://intranet.example/"
	p.ProbeKey = strings.Repeat("ab", 32)
	if err := s.change(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: p}); err != nil {
		t.Fatal(err)
	}
	saved := s.state.Places[0]
	if saved.ProbeKey != "" {
		t.Fatal("a key given by the interface")
	}
	saved.ProbeKey = strings.Repeat("cd", 32)
	edit := proto.Clone(saved).(*agentv1.Place)
	edit.ProbeKey, edit.Name = strings.Repeat("ef", 32), "Bureau"
	if err := s.change(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: edit}); err != nil {
		t.Fatal(err)
	}
	if got := s.state.Places[0].ProbeKey; got != strings.Repeat("cd", 32) {
		t.Fatalf("key %q after another name", got)
	}
	edit = proto.Clone(s.state.Places[0]).(*agentv1.Place)
	edit.ProbeUrl = "https://autre.example/"
	if err := s.change(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: edit}); err != nil {
		t.Fatal(err)
	}
	if got := s.state.Places[0].ProbeKey; got != "" {
		t.Fatalf("key %q kept for another page", got)
	}
}

func TestValidateProbeText(t *testing.T) {
	for _, c := range []struct {
		url, text string
		ok        bool
	}{
		{"https://intranet.example/", "Intranet de l’Entreprise", true},
		{"", "Intranet", false},
		{"https://intranet.example/", "deux\nlignes", false},
		{"https://intranet.example/", strings.Repeat("a", 257), false},
	} {
		v := testVPN()
		v.ProbeUrl, v.ProbeText = c.url, c.text
		if err := Validate(v); (err == nil) != c.ok {
			t.Errorf("Validate(%q, %q) = %v", c.url, c.text, err)
		}
	}
	v := testVPN()
	for key, ok := range map[string]bool{"": true, strings.Repeat("ab", 32): true, strings.Repeat("AB", 32): false, "abcd": false, strings.Repeat("zz", 32): false} {
		v.ProbeKey = key
		if err := Validate(v); (err == nil) != ok {
			t.Errorf("key %q: %v", key, err)
		}
	}
}

// A page that misses one answer stays ticked for probeGrace after its last
// answer, for the same page only; then it shows it does not answer.
func TestProbeGrace(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}, probes: map[string]vpnvmv1.Probe{}, keys: map[string][]byte{}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id, v.ProbeUrl = "010203040506", "https://intranet.example/"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	vpns := []*agentv1.Vpn{v}
	if err := l.Apply(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	vm.probes[v.Id] = vpnvmv1.Probe_PROBE_REACHABLE
	if err := l.Refresh(context.Background(), vpns); err != nil || v.Probe != "reachable" {
		t.Fatalf("probe %q, %v", v.Probe, err)
	}
	vm.probes[v.Id] = vpnvmv1.Probe_PROBE_UNREACHABLE
	if err := l.Refresh(context.Background(), vpns); err != nil || v.Probe != "reachable" {
		t.Fatalf("one answer missed: probe %q, %v", v.Probe, err)
	}
	l.reached[v.Id] = reached{v.ProbeUrl, time.Now().Add(-probeGrace)}
	if err := l.Refresh(context.Background(), vpns); err != nil || v.Probe != "unreachable" {
		t.Fatalf("silent for long: probe %q, %v", v.Probe, err)
	}
	l.reached[v.Id] = reached{"https://autre.example/", time.Now()}
	if err := l.Refresh(context.Background(), vpns); err != nil || v.Probe != "unreachable" {
		t.Fatalf("another page ticked: probe %q, %v", v.Probe, err)
	}
}
