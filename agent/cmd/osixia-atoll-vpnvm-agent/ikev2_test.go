package main

import (
	"errors"
	"google.golang.org/protobuf/proto"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

const testCA = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQQ==\n-----END CERTIFICATE-----\n"

func ikeTunnel() *vpnvmv1.Tunnel {
	return &vpnvmv1.Tunnel{Id: "0123456789ab", Kind: vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2, Endpoint: "198.51.100.7:4500", LocalAddress: "10.203.255.19", AllowedIps: []string{"10.0.0.0/8", "192.168.40.0/24"},
		Ikev2: &vpnvmv1.Ikev2{ServerId: "vpn.atelier.example", Ca: []byte(testCA), Identity: "marie@atelier.example", Password: []byte(`pa"ss}\nword`)}}
}

// The configuration of strongSwan: one connection per tunnel, the key of
// its VTI interface, NAT traversal, the server by its authority, the person by EAP;
// the password in base64, nothing of it in the syntax.
func TestSwanctlConf(t *testing.T) {
	conf, cas := swanctlConf([]*vpnvmv1.Tunnel{ikeTunnel(), {Id: "ffffffffffff"}})
	for _, want := range []string{"t0123456789ab {", "remote_addrs = 198.51.100.7", "remote_port = 4500", "encap = yes", "vips = 0.0.0.0", "local_addrs = 10.203.255.19", "mobike = no", "mark_in = 2003", "mark_out = 2003", "auth = eap-mschapv2", "eap_id = marie@atelier.example",
		"id = vpn.atelier.example", "cacerts = 0123456789ab.pem", "remote_ts = 10.0.0.0/8,192.168.40.0/24", "keyingtries = 0", "secret = 0s"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "start_action") || strings.Contains(conf, "if_id") || strings.Contains(conf, "ffffffffffff") || strings.Contains(conf, "pa\"ss") || string(cas["0123456789ab.pem"]) != testCA {
		t.Fatalf("a WireGuard tunnel, or the password in clear:\n%s", conf)
	}
}

// The algorithms of a tunnel replace those of strongSwan, in the syntax only
// once checked; without any, nothing is written of them.
func TestSwanctlAlgorithms(t *testing.T) {
	conf, _ := swanctlConf([]*vpnvmv1.Tunnel{ikeTunnel()})
	if strings.Contains(conf, "proposals") || !strings.Contains(conf, "auth = pubkey") {
		t.Fatalf("algorithms nobody asked for:\n%s", conf)
	}
	tunnel := ikeTunnel()
	tunnel.Ikev2.IkeAlgorithms = []string{"aes256gcm16-prfsha384-ecp384", "aes256-sha256-modp3072"}
	tunnel.Ikev2.EspAlgorithms = []string{"aes256gcm16-ecp384"}
	tunnel.Ikev2.Signatures = []string{"ecdsa-256-sha256", "rsa-3072-sha256"}
	config := &vpnvmv1.Config{Generation: 1, Tunnels: []*vpnvmv1.Tunnel{tunnel}}
	if err := vpnvm.Validate(config); err != nil {
		t.Fatal(err)
	}
	conf, _ = swanctlConf(config.Tunnels)
	for _, want := range []string{"\t\tproposals = aes256gcm16-prfsha384-ecp384,aes256-sha256-modp3072\n", "\t\t\t\tesp_proposals = aes256gcm16-ecp384\n", "auth = ecdsa-256-sha256-rsa-3072-sha256\n"} {
		if strings.Count(conf, want) != 1 {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "default") || strings.Contains(conf, "auth = pubkey\n\t\t\tid = vpn") {
		t.Fatalf("another choice left:\n%s", conf)
	}
	for name, change := range map[string]func(*vpnvmv1.Ikev2){
		"injection":       func(i *vpnvmv1.Ikev2) { i.EspAlgorithms = []string{"aes256gcm16\n\t\t\t\tupdown = /bin/sh"} },
		"default":         func(i *vpnvmv1.Ikev2) { i.IkeAlgorithms = append(i.IkeAlgorithms, "default") },
		"weak":            func(i *vpnvmv1.Ikev2) { i.EspAlgorithms = []string{"null-sha256"} },
		"one side":        func(i *vpnvmv1.Ikev2) { i.EspAlgorithms = nil },
		"signature":       func(i *vpnvmv1.Ikev2) { i.Signatures = []string{"any"} },
		"too many of one": func(i *vpnvmv1.Ikev2) { i.IkeAlgorithms = slices.Repeat(i.IkeAlgorithms, 9) },
	} {
		bad := proto.Clone(config).(*vpnvmv1.Config)
		change(bad.Tunnels[0].Ikev2)
		if vpnvm.Validate(bad) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A tunnel without algorithms in common with its server is started again
// each minute, not at each status, its cause still told; its connection
// without traffic, of no use, ends first, never one that is up. Other
// algorithms start it at once.
func TestRetryAlgorithms(t *testing.T) {
	swanctlDir = t.TempDir()
	var ran []string
	var mu sync.Mutex
	var sas []*viciSection
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, _ string, args ...string) (string, error) {
		if path == swanctlPath && args[0] != "--load-all" {
			ran = append(ran, args[0])
		}
		if len(args) > 1 && args[0] == "link" && args[1] == "show" {
			return "", errors.New("no such device")
		}
		return "", nil
	}, forget: func([]netip.Addr) error { return nil }}
	v.vici = fakeCharon(t, func() []*viciSection { mu.Lock(); defer mu.Unlock(); return sas })
	setSAs := func(s ...*viciSection) { mu.Lock(); defer mu.Unlock(); sas = s }
	tunnel := ikeTunnel()
	apply := func() {
		t.Helper()
		if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{tunnel}}); err != nil {
			t.Fatal(err)
		}
	}
	const failed = vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS
	expect := func(when string, want ...string) {
		t.Helper()
		if !slices.Equal(ran, want) {
			t.Fatalf("%s: %v", when, ran)
		}
		ran = nil
	}
	apply()
	expect("first", "--initiate")
	v.setFailure(tunnel.Id, failed)
	if f := v.status().GetStatus().Tunnels[0].Failure; f != failed {
		t.Fatalf("cause %v", f)
	}
	expect("too soon")
	setSAs(listSA("t0123456789ab", "ESTABLISHED", "10.8.0.12", "", ""))
	v.retried[tunnel.Id] = time.Now().Add(-algorithmsRetry)
	if f := v.status().GetStatus().Tunnels[0].Failure; f != failed {
		t.Fatalf("cause lost while trying again: %v", f)
	}
	expect("a minute later", "--terminate", "--initiate")
	v.status()
	expect("just tried")
	setSAs(listSA("t0123456789ab", "ESTABLISHED", "10.8.0.12", "t0123456789ab", "INSTALLED"))
	apply()
	expect("up")
	setSAs()
	tunnel = ikeTunnel()
	tunnel.Ikev2.IkeAlgorithms, tunnel.Ikev2.EspAlgorithms = []string{"aes256gcm16-prfsha256-ecp256"}, []string{"aes256gcm16"}
	v.setFailure(tunnel.Id, failed)
	apply()
	expect("other algorithms", "--initiate")
	if f := v.failure(tunnel.Id); f != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED {
		t.Fatalf("former cause %v", f)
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
	for _, want := range []string{"ip link add dev aw0123456789ab type vti key 2003 local 10.203.255.19 remote 198.51.100.7", "sysctl /proc/sys/net/ipv4/conf/aw0123456789ab/disable_policy", "swanctl --load-all --noprompt"} {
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
	if len(s.Tunnels) != 1 || s.Tunnels[0].LatestHandshake == 0 || !slices.Contains(ran, "ip address add 10.8.0.12/32 dev aw0123456789ab") {
		t.Fatalf("status %v, ran %v", s, ran)
	}
}

// Several tunnels of IKEv2 reach one server, each from its own local
// address, one of those kept for them, written as it is.
func TestIKEv2LocalAddresses(t *testing.T) {
	valid := func(tunnels ...*vpnvmv1.Tunnel) error { return vpnvm.Validate(&vpnvmv1.Config{Tunnels: tunnels}) }
	one, two := ikeTunnel(), ikeTunnel()
	two.Id, two.LocalAddress = "0123456789ac", "10.203.255.20"
	if err := valid(one, two); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "10.203.255.19", "10.203.255.2", "10.203.255.1", "10.203.255.32", "10.203.254.16", "::ffff:10.203.255.20", "10.203.255.20/32", "%any"} {
		two.LocalAddress = bad
		if valid(one, two) == nil {
			t.Errorf("local address %q accepted", bad)
		}
	}
	key := make([]byte, 32)
	wireguard := &vpnvmv1.Tunnel{Id: "0123456789ad", PrivateKey: key, PeerKey: key, Endpoint: "198.51.100.7:51820"}
	if err := valid(one, wireguard); err != nil {
		t.Fatal(err)
	}
	wireguard.LocalAddress = "10.203.255.21"
	if valid(one, wireguard) == nil {
		t.Error("a local address on a tunnel of WireGuard")
	}
}

// Two tunnels to one server: the first removed is ended before its interface
// goes, the other neither started again nor moved; the failure of one stays
// its own; one that does not end leaves the configuration failed.
func TestTwoIKEv2TunnelsToOneServer(t *testing.T) {
	swanctlDir = t.TempDir()
	var mu sync.Mutex
	var ran []string
	sas := map[string]*viciSection{}
	stuck := false
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		ran = append(ran, filepath.Base(path)+" "+strings.Join(args, " "))
		if len(args) > 1 && args[0] == "link" && args[1] == "show" {
			return "", errors.New("no such device")
		}
		if args[0] == "--terminate" {
			if !stuck {
				delete(sas, args[2])
			}
			// As swanctl does when the server does not answer.
			return "", errors.New("terminating SA failed")
		}
		return "", nil
	}, forget: func([]netip.Addr) error { return nil }}
	v.vici = fakeCharon(t, func() []*viciSection {
		mu.Lock()
		defer mu.Unlock()
		var list []*viciSection
		for _, name := range slices.Sorted(maps.Keys(sas)) {
			list = append(list, sas[name])
		}
		return list
	})
	one, two := ikeTunnel(), ikeTunnel()
	two.Id, two.LocalAddress = "0123456789ac", "10.203.255.20"
	two.Ikev2.Identity = "paul"
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{one, two}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip link add dev aw0123456789ab type vti key 2003 local 10.203.255.19 remote 198.51.100.7", "ip link add dev aw0123456789ac type vti key 2004 local 10.203.255.20 remote 198.51.100.7"} {
		if !slices.Contains(ran, want) {
			t.Fatalf("not run: %q in %v", want, ran)
		}
	}
	mu.Lock()
	sas["t"+one.Id] = listSA("t"+one.Id, "ESTABLISHED", "10.8.0.12", "t"+one.Id, "INSTALLED")
	mu.Unlock()
	v.setFailure(two.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED)
	s := v.status().GetStatus().Tunnels
	if s[0].LatestHandshake == 0 || s[0].Failure != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED || s[1].LatestHandshake != 0 || s[1].Failure != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED {
		t.Fatalf("states %v", s)
	}
	mu.Lock()
	sas["t"+two.Id] = listSA("t"+two.Id, "ESTABLISHED", "10.8.0.13", "t"+two.Id, "INSTALLED")
	ran = nil
	mu.Unlock()
	v.setFailure(two.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED)
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{two}}); err != nil {
		t.Fatal(err)
	}
	end := slices.Index(ran, "swanctl --terminate --ike t0123456789ab --force --timeout 1")
	if gone := slices.Index(ran, "ip link del dev aw0123456789ab"); end < 0 || gone < end {
		t.Fatalf("the first not ended before its interface goes: %v", ran)
	}
	for _, c := range ran {
		if strings.HasPrefix(c, "swanctl --initiate") || strings.HasPrefix(c, "swanctl --terminate --ike t0123456789ac") || strings.Contains(c, "key 2003") {
			t.Fatalf("the second touched: %q", c)
		}
	}
	// Its address taken by a tunnel of another account: started, the second
	// untouched.
	three := ikeTunnel()
	three.Id, three.Ikev2.Identity = "0123456789ad", "lucie"
	ran = nil
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{three, two}}); err != nil {
		t.Fatal(err)
	}
	if got := slices.DeleteFunc(slices.Clone(ran), func(c string) bool {
		return !strings.HasPrefix(c, "swanctl --i") && !strings.HasPrefix(c, "swanctl --t")
	}); !slices.Equal(got, []string{"swanctl --initiate --child t0123456789ad --ike t0123456789ad --timeout 1"}) {
		t.Fatalf("connections %v", got)
	}
	mu.Lock()
	stuck, ran = true, nil
	mu.Unlock()
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{three}}); err == nil || !v.status().GetStatus().Failed || slices.ContainsFunc(ran, func(c string) bool { return strings.HasPrefix(c, "ip link") || strings.HasPrefix(c, "ip rule add") }) {
		t.Fatalf("a connection that does not end: %v, ran %v", err, ran)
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

// The clock of the VM moved: the tunnels connect again, their certificates
// judged by the new date, but one whose account was refused.
func TestClockMovedRechecksCertificates(t *testing.T) {
	swanctlDir = t.TempDir()
	var ran []string
	var mu sync.Mutex
	var sas []*viciSection
	setSAs := func(s ...*viciSection) {
		mu.Lock()
		defer mu.Unlock()
		sas = s
	}
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
		if path == swanctlPath && (args[0] == "--initiate" || args[0] == "--terminate") {
			ran = append(ran, args[0])
		}
		if len(args) > 1 && args[0] == "link" && args[1] == "show" {
			return "", errors.New("no such device")
		}
		return "", nil
	}, forget: func([]netip.Addr) error { return nil }}
	v.vici = fakeCharon(t, func() []*viciSection {
		mu.Lock()
		defer mu.Unlock()
		return sas
	})
	v.clockMoved(time.Hour) // Before any configuration: nothing.
	account := ikeTunnel()
	machine := ikeTunnel()
	machine.Ikev2.Identity, machine.Ikev2.Password = "", nil
	machine.Ikev2.Certificate, machine.Ikev2.PrivateKey = []byte(testCA), []byte("key")
	const none, refused, untrusted = vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_SERVER_UNTRUSTED
	for _, c := range []struct {
		name    string
		tunnel  *vpnvmv1.Tunnel
		failure vpnvmv1.TunnelFailure
		up      bool
		moved   time.Duration
		want    []string
	}{
		{"up", account, none, true, time.Hour, []string{"--terminate", "--initiate"}},
		{"up, went back", account, none, true, -time.Hour, []string{"--terminate", "--initiate"}},
		{"up, moved by little", account, none, true, 10 * time.Second, nil},
		{"server refused for its date", account, untrusted, false, time.Hour, []string{"--initiate"}},
		{"account refused", account, refused, false, time.Hour, nil},
		{"certificate of the computer refused", machine, refused, false, time.Hour, []string{"--initiate"}},
	} {
		setSAs()
		if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{c.tunnel}}); err != nil {
			t.Fatal(err)
		}
		v.setFailure(c.tunnel.Id, c.failure)
		if c.up {
			setSAs(listSA("t0123456789ab", "ESTABLISHED", "10.8.0.12", "t0123456789ab", "INSTALLED"))
		}
		ran = nil
		v.clockMoved(c.moved)
		if !slices.Equal(ran, c.want) {
			t.Errorf("%s: %v", c.name, ran)
		}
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
	v := &tunnels{forget: func([]netip.Addr) error { return nil }, changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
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
	if slices.ContainsFunc(ran, func(c string) bool { return strings.HasPrefix(c, "ip address add") }) {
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
	conf, _ := swanctlConf([]*vpnvmv1.Tunnel{tunnel})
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

// A tunnel refused, not tried again, does not keep its address from the one
// its server gives it to; both up, the first keeps it.
func TestIKEAddressOfTunnelDown(t *testing.T) {
	swanctlDir = t.TempDir()
	var mu sync.Mutex
	var sas []*viciSection
	var ran []string
	v := &tunnels{changed: make(chan struct{}, 1), forget: func([]netip.Addr) error { return nil }}
	v.command = func(_, _ string, args ...string) (string, error) {
		ran = append(ran, strings.Join(args, " "))
		return "", nil
	}
	v.vici = fakeCharon(t, func() []*viciSection { mu.Lock(); defer mu.Unlock(); return sas })
	a, b := ikeTunnel(), ikeTunnel()
	b.Id, b.LocalAddress = "ffffffffffff", "10.203.255.18"
	a.Dns, b.Dns, a.DnsSource, b.DnsSource = nil, nil, "", ""
	if err := v.apply(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{a, b}}); err != nil {
		t.Fatal(err)
	}
	status := func(up ...*vpnvmv1.Tunnel) (bool, bool) {
		mu.Lock()
		sas = nil
		for _, u := range up {
			sas = append(sas, listSA("t"+u.Id, "ESTABLISHED", "10.8.0.12", "t"+u.Id, "INSTALLED"))
		}
		mu.Unlock()
		s := v.status().GetStatus().Tunnels
		return s[0].LatestHandshake != 0, s[1].LatestHandshake != 0
	}
	if first, second := status(a, b); !first || second {
		t.Fatal("one address for two tunnels", first, second)
	}
	// Down, nothing is changed: it is to find its address again.
	if status(); v.given[a.Id] == "" {
		t.Fatal("address of a tunnel down taken off")
	}
	v.setFailure(a.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED)
	ran = nil
	if first, second := status(b); first || !second || v.given[a.Id] != "" {
		t.Fatal("address of a tunnel down kept from another", first, second, v.given)
	}
	flushed := slices.Index(ran, "address flush dev "+vpnvm.Interface(a.Id))
	added := slices.Index(ran, "address add 10.8.0.12/32 dev "+vpnvm.Interface(b.Id))
	if flushed < 0 || added < flushed {
		t.Fatal(ran)
	}
}
