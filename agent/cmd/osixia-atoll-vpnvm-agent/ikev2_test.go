package main

import (
	"errors"
	"google.golang.org/protobuf/proto"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

const testCA = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQQ==\n-----END CERTIFICATE-----\n"

func ikeTunnel() *vpnvmv1.Tunnel {
	return &vpnvmv1.Tunnel{Id: "0123456789ab", Kind: vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2, Endpoint: "198.51.100.7:4500", AllowedIps: []string{"10.0.0.0/8", "192.168.40.0/24"},
		Ikev2: &vpnvmv1.Ikev2{ServerId: "vpn.atelier.example", Ca: []byte(testCA), Identity: "marie@atelier.example", Password: []byte(`pa"ss}\nword`)}}
}

// The configuration of strongSwan: one connection per tunnel, the key of
// its VTI interface, NAT traversal, the server by its authority, the person by EAP;
// the password in base64, nothing of it in the syntax.
func TestSwanctlConf(t *testing.T) {
	conf, cas := swanctlConf([]*vpnvmv1.Tunnel{ikeTunnel(), {Id: "ffffffffffff"}}, map[string]int{"0123456789ab": 1003})
	for _, want := range []string{"t0123456789ab {", "remote_addrs = 198.51.100.7", "remote_port = 4500", "encap = yes", "vips = 0.0.0.0", "mark_in = 1003", "mark_out = 1003", "auth = eap-mschapv2", "eap_id = marie@atelier.example",
		"id = vpn.atelier.example", "cacerts = 0123456789ab.pem", "remote_ts = 10.0.0.0/8,192.168.40.0/24", "keyingtries = 0", "secret = 0s"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "start_action") || strings.Contains(conf, "if_id") || strings.Contains(conf, "ffffffffffff") || strings.Contains(conf, "pa\"ss") || string(cas["0123456789ab.pem"]) != testCA {
		t.Fatalf("a WireGuard tunnel, or the password in clear:\n%s", conf)
	}
}

// A tunnel of IKEv2 is mounted on a VTI interface toward its server and loaded into charon;
// once up, its address goes on its interface and it is reported up.
func TestApplyIKEv2(t *testing.T) {
	swanctlDir = t.TempDir()
	var ran []string
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
		ran = append(ran, filepath.Base(path)+" "+strings.Join(args, " "))
		if len(args) > 1 && args[0] == "link" && args[1] == "show" {
			return "", errors.New("no such device")
		}
		return "", nil
	}}
	v.vici = fakeCharon(t, func() []*viciSection {
		return []*viciSection{listSA("t0123456789ab", "ESTABLISHED", "10.8.0.12", "t0123456789ab", "INSTALLED")}
	})
	if err := v.apply(&vpnvmv1.Config{Generation: 3, Tunnels: []*vpnvmv1.Tunnel{ikeTunnel()}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip link add dev aw0123456789ab type vti key 1000 remote 198.51.100.7", "sysctl /proc/sys/net/ipv4/conf/aw0123456789ab/disable_policy", "swanctl --load-all --noprompt"} {
		if !slices.Contains(ran, want) {
			t.Fatalf("not run: %q in %v", want, ran)
		}
	}
	if slices.ContainsFunc(ran, func(c string) bool { return strings.HasPrefix(c, "wg ") }) {
		t.Fatal("WireGuard set on a tunnel of IKEv2")
	}
	if info, err := os.Stat(filepath.Join(swanctlDir, "swanctl.conf")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("configuration %v %v", info, err)
	}
	s := v.status().GetStatus()
	if len(s.Tunnels) != 1 || s.Tunnels[0].LatestHandshake == 0 || !slices.Contains(ran, "ip address replace 10.8.0.12/32 dev aw0123456789ab") {
		t.Fatalf("status %v, ran %v", s, ran)
	}
}

// One tunnel of IKEv2 per server: a second one to the same address is
// refused, the VTI interfaces telling their packets apart by it.
func TestOneIKEv2TunnelPerServer(t *testing.T) {
	one := ikeTunnel()
	if err := vpnvm.Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{one}}); err != nil {
		t.Fatal(err)
	}
	two := ikeTunnel()
	two.Id = "0123456789ac"
	if vpnvm.Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{one, two}}) == nil {
		t.Fatal("two tunnels of IKEv2 to one server")
	}
	two.Endpoint = "198.51.100.8:4500"
	if err := vpnvm.Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{one, two}}); err != nil {
		t.Fatal(err)
	}
}

// charon starts no tunnel itself: this agent starts those without
// connection; one refused waits for another configuration, a new password
// starting it again, once up or connecting, by ending its connection first.
func TestStartIKE(t *testing.T) {
	swanctlDir = t.TempDir()
	var ran []string
	var mu sync.Mutex
	var sas []*viciSection
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
		if path == swanctlPath && (args[0] == "--initiate" || args[0] == "--terminate") {
			ran = append(ran, args[0])
		}
		if len(args) > 1 && args[0] == "link" && args[1] == "show" {
			return "", errors.New("no such device")
		}
		return "", nil
	}, forget: func([]netip.Addr) error { return nil }}
	v.vici = fakeCharon(t, func() []*viciSection { mu.Lock(); defer mu.Unlock(); return sas })
	setSAs := func(s ...*viciSection) { mu.Lock(); defer mu.Unlock(); sas = s }
	apply := func(tunnel *vpnvmv1.Tunnel) []string {
		ran = nil
		if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{tunnel}}); err != nil {
			t.Fatal(err)
		}
		return ran
	}
	tunnel := ikeTunnel()
	if got := apply(tunnel); !slices.Equal(got, []string{"--initiate"}) {
		t.Fatalf("first %v", got)
	}
	v.setFailure(tunnel.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED)
	if got := apply(tunnel); len(got) != 0 || v.status().GetStatus().Tunnels[0].Failure != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED {
		t.Fatalf("refused, tried again with the same account: %v", got)
	}
	tunnel = ikeTunnel()
	tunnel.Ikev2.Password = []byte("nouveau")
	if got := apply(tunnel); !slices.Equal(got, []string{"--initiate"}) || v.failure(tunnel.Id) != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED {
		t.Fatalf("new password %v", got)
	}
	setSAs(listSA("t0123456789ab", "CONNECTING", "", "", ""))
	v.setFailure(tunnel.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER)
	if got := apply(tunnel); len(got) != 0 {
		t.Fatalf("connecting, started again: %v", got)
	}
	tunnel = ikeTunnel()
	tunnel.Ikev2.Password = []byte("encore")
	if got := apply(tunnel); !slices.Equal(got, []string{"--terminate", "--initiate"}) {
		t.Fatalf("changed while connecting %v", got)
	}
	// Its sources alone changed: nothing to do with charon.
	setSAs()
	v.setFailure(tunnel.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED)
	tunnel = ikeTunnel()
	tunnel.Ikev2.Password = []byte("encore")
	tunnel.Sources = []string{"10.203.1.2"}
	if got := apply(tunnel); len(got) != 0 {
		t.Fatalf("sources changed, tried again: %v", got)
	}
	if err := v.apply(&vpnvmv1.Config{}); err != nil || v.failure(tunnel.Id) != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED || len(v.loaded) != 0 {
		t.Fatalf("removed %v", err)
	}
}

// The probe of a tunnel of IKEv2 asks from the address its server gave,
// once up, found by its interface; the address goes on the interface once,
// not at each status.
func TestProbeOfIKEv2(t *testing.T) {
	swanctlDir = t.TempDir()
	tunnel := ikeTunnel()
	tunnel.Probe = "https://intranet.atelier.example/"
	tunnel.Dns = []string{"10.0.0.53"}
	tunnel.DnsSource = "10.203.254.16"
	if !slices.ContainsFunc(tunnelRules(tunnel, "eth0"), func(r []string) bool { return slices.Equal(r, []string{"oif", "aw0123456789ab"}) }) {
		t.Fatalf("no rule for its probe: %v", tunnelRules(tunnel, "eth0"))
	}
	plain := ikeTunnel()
	if slices.ContainsFunc(tunnelRules(plain, "eth0"), func(r []string) bool { return r[0] == "oif" }) {
		t.Fatal("a rule by interface without probe")
	}
	var ran []string
	var mu sync.Mutex
	var sas []*viciSection
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
		ran = append(ran, filepath.Base(path)+" "+strings.Join(args, " "))
		if len(args) > 1 && args[0] == "link" && args[1] == "show" {
			return "", errors.New("no such device")
		}
		return "", nil
	}}
	v.vici = fakeCharon(t, func() []*viciSection { mu.Lock(); defer mu.Unlock(); return sas })
	setSAs := func(s ...*viciSection) { mu.Lock(); defer mu.Unlock(); sas = s }
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{tunnel}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ran, "ip rule add priority 1001 oif aw0123456789ab lookup 1000") {
		t.Fatalf("rule not added: %v", ran)
	}
	if p := v.probed(); len(p) != 1 || p[0].handshake != 0 {
		t.Fatalf("probed before up: %v", p)
	}
	setSAs(listSA("t0123456789ab", "ESTABLISHED", "10.98.0.7", "t0123456789ab", "INSTALLED"))
	v.status()
	ran = nil
	v.status()
	if slices.ContainsFunc(ran, func(c string) bool { return strings.HasPrefix(c, "ip address replace") }) {
		t.Fatalf("address put again: %v", ran)
	}
	p := v.probed()
	if len(p) != 1 || p[0].handshake == 0 || !slices.Equal(p[0].Addresses, []string{"10.98.0.7/32"}) || len(tunnel.Addresses) != 0 {
		t.Fatalf("probed %v", p)
	}
	if r, err := probeRequest(p[0].Tunnel, nil); err != nil || r.Source != "10.98.0.7" {
		t.Fatalf("request %v %v", r, err)
	}
	// Down: no address, no probe.
	setSAs()
	v.status()
	if p := v.probed(); len(p) != 1 || p[0].handshake != 0 || len(p[0].Addresses) != 0 {
		t.Fatalf("probed down %v", p)
	}
}

const testKey = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n"

// By the certificate of this computer: its certificate and its key in their
// directories, 0600, no account; one or the other, never both.
func TestIKEv2ByComputer(t *testing.T) {
	tunnel := ikeTunnel()
	tunnel.Ikev2.Identity, tunnel.Ikev2.Password = "", nil
	tunnel.Ikev2.Certificate, tunnel.Ikev2.PrivateKey = []byte(testCA), []byte(testKey)
	if err := vpnvm.Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{tunnel}}); err != nil {
		t.Fatal(err)
	}
	conf, _ := swanctlConf([]*vpnvmv1.Tunnel{tunnel}, map[string]int{tunnel.Id: 1000})
	for _, want := range []string{"send_cert = always", "auth = pubkey\n\t\t\tcerts = 0123456789ab.pem", "private-0123456789ab {\n\t\tfile = 0123456789ab.pem"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "eap") {
		t.Fatalf("an account:\n%s", conf)
	}
	swanctlDir = t.TempDir()
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
		if len(args) > 1 && args[0] == "link" && args[1] == "show" {
			return "", errors.New("no such device")
		}
		return "", nil
	}}
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{tunnel}}); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{"x509": testCA, "private": testKey} {
		path := filepath.Join(swanctlDir, dir, "0123456789ab.pem")
		if b, err := os.ReadFile(path); err != nil || string(b) != want {
			t.Fatalf("%s: %v", dir, err)
		}
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("%s %v", dir, info.Mode())
		}
	}
	// Removed with its tunnel.
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{ikeTunnel()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(swanctlDir, "private", "0123456789ab.pem")); err == nil {
		t.Fatal("the key of this computer stays")
	}
	for name, change := range map[string]func(*vpnvmv1.Ikev2){
		"both":     func(i *vpnvmv1.Ikev2) { i.Identity, i.Password = "marie", []byte("secret") },
		"no key":   func(i *vpnvmv1.Ikev2) { i.PrivateKey = nil },
		"bad key":  func(i *vpnvmv1.Ikev2) { i.PrivateKey = []byte("secret") },
		"bad cert": func(i *vpnvmv1.Ikev2) { i.Certificate = []byte("x") },
	} {
		bad := proto.Clone(tunnel).(*vpnvmv1.Tunnel)
		change(bad.Ikev2)
		if vpnvm.Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{bad}}) == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
