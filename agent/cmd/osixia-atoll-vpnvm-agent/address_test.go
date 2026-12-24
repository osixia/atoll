package main

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// The server of a tunnel chooses its address, but not one of Atoll, a
// special one, nor one of another tunnel: the connection is ended, its
// destinations stay unreachable, and it is tried again a minute later.
func TestAddressGivenByIKEv2(t *testing.T) {
	const (
		dev   = "dev aw0123456789ab"
		shut  = "ip route replace unreachable 10.0.0.0/8 table 1000"
		open  = "ip route replace 10.0.0.0/8 " + dev + " table 1000"
		ended = "swanctl --terminate --ike t0123456789ab --force --timeout 1"
		start = "swanctl --initiate --child t0123456789ab --ike t0123456789ab --timeout 1"
	)
	swanctlDir = t.TempDir()
	var ran []string
	var mu sync.Mutex
	var sas []*viciSection
	v := &tunnels{changed: make(chan struct{}, 1), forget: func(a []netip.Addr) error {
		ran = append(ran, "forget "+a[0].String())
		return nil
	}}
	fail := ""
	v.command = func(path, _ string, args ...string) (string, error) {
		line := filepath.Base(path) + " " + strings.Join(args, " ")
		ran = append(ran, line)
		if fail != "" && strings.HasPrefix(line, fail) {
			return "", errors.New("refused by the kernel")
		}
		return "", nil
	}
	v.vici = fakeCharon(t, func() []*viciSection { mu.Lock(); defer mu.Unlock(); return sas })
	give := func(address string) *vpnvmv1.TunnelStatus {
		mu.Lock()
		sas = []*viciSection{listSA("t0123456789ab", "ESTABLISHED", address, "t0123456789ab", "INSTALLED")}
		mu.Unlock()
		ran = nil
		return v.status().GetStatus().Tunnels[0]
	}
	ike := ikeTunnel()
	ike.AllowedIps, ike.Sources, ike.Dns, ike.DnsSource = []string{"10.0.0.0/8"}, []string{"10.203.2.2"}, nil, ""
	other := &vpnvmv1.Tunnel{Id: "ffffffffffff", Endpoint: "198.51.100.9:51820", Addresses: []string{"10.9.0.2/24"}, AllowedIps: []string{"10.9.0.0/24"},
		Dns: []string{"10.9.0.53"}, DnsSource: "10.203.254.17", PrivateKey: make([]byte, 32), PeerKey: make([]byte, 32)}
	config := &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{ike, other}}
	if err := v.apply(config); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ran, shut) || slices.Contains(ran, open) {
		t.Fatalf("open before any address: %v", ran)
	}
	for _, bad := range []string{"10.203.2.2", "10.203.254.2", "10.203.255.19", "0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.5", "255.255.255.255",
		"10.9.0.2", "10.9.0.53", "198.51.100.9", "198.51.100.7"} {
		v.failures = nil
		s := give(bad)
		if s.LatestHandshake != 0 || s.Failure != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ADDRESS || !slices.Contains(ran, shut) || !slices.Contains(ran, ended) ||
			slices.ContainsFunc(ran, func(c string) bool { return c == open || strings.HasPrefix(c, "ip address add") }) {
			t.Errorf("%s taken: %v, %v", bad, s, ran)
		}
	}
	// Ended once, then tried again a minute later only.
	if give("10.203.2.2"); slices.Contains(ran, ended) || slices.Contains(ran, start) {
		t.Fatalf("ended or started at each status: %v", ran)
	}
	v.retried[ike.Id] = time.Now().Add(-2 * algorithmsRetry)
	if give("10.203.2.2"); !slices.Contains(ran, start) {
		t.Fatalf("not tried again: %v", ran)
	}
	want := func(address string) []string {
		return []string{shut, "ip address flush " + dev, "ip address add " + address + "/32 " + dev, "forget 10.203.2.2", open}
	}
	passage := func() []string {
		return slices.DeleteFunc(slices.Clone(ran), func(c string) bool { return strings.HasPrefix(c, "wg ") })
	}
	if s := give("10.8.0.12"); s.LatestHandshake == 0 || s.Failure != 0 || !slices.Equal(passage(), want("10.8.0.12")) {
		t.Fatalf("address not taken: %v, %v", s, ran)
	}
	// Another one at its reconnection replaces it, closed meanwhile.
	if s := give("10.8.0.13"); s.LatestHandshake == 0 || !slices.Equal(passage(), want("10.8.0.13")) {
		t.Fatalf("address not replaced: %v, %v", s, ran)
	}
	// The same configuration given again leaves it open.
	ran = nil
	if err := v.apply(proto.Clone(config).(*vpnvmv1.Config)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ran, open) || slices.Contains(ran, shut) {
		t.Fatalf("closed by the same configuration: %v", ran)
	}
	// An address that cannot be put leaves everything closed.
	fail = "ip address add"
	if s := give("10.8.0.14"); s.LatestHandshake != 0 || slices.Contains(ran, open) || !slices.Contains(ran, shut) {
		t.Fatalf("open without its address: %v, %v", s, ran)
	}
	fail = ""
	give("10.8.0.14")
	// Its connection changed: closed until it has an address again.
	config = proto.Clone(config).(*vpnvmv1.Config)
	config.Tunnels[0].Ikev2.Password = []byte("another")
	ran = nil
	if err := v.apply(config); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ran, shut) || slices.Contains(ran, open) {
		t.Fatalf("open while it connects again: %v", ran)
	}
}
