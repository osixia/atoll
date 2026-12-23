package vpn

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
	"google.golang.org/protobuf/proto"
)

// The private network of the computer, from its configuration: before any
// vault opens, the computer goes out by it alone, its uses in the space of
// a person erased, and nobody gives it direct Internet back; its
// private key never leaves in a response.
func TestComputerNetwork(t *testing.T) {
	d := &policyDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian", HostEnvironment}, d)
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	net := &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:51820", ServerKey: testKey(2), AllowedIPs: []string{"0.0.0.0/0"},
		DNS: []string{"10.8.0.1"}, SetBy: "par l’administrateur"}
	s.Computer = func() *ComputerNet { return net }

	// Without its key nor its address, it waits: no tunnel, yet the
	// computer is kept within its tunnels.
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.find(ComputerVPNID) != nil || !slices.Contains(d.only, HostEnvironment) {
		t.Fatalf("waiting: effective %v, tunnels only %v", s.effective, d.only)
	}
	r := s.Snapshot()
	if i := slices.IndexFunc(r.Vpns, func(v *agentv1.Vpn) bool { return v.Id == ComputerVPNID }); i < 0 || r.Vpns[i].PublicKey != "" || r.Vpns[i].Link != "off" {
		t.Fatalf("waiting connection in the response: %v", r.Vpns)
	}

	net.PrivateKey, net.Addresses = testKey(1), []string{"10.8.0.12/32"}
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	e := s.find(ComputerVPNID)
	if e == nil || !Required(e, HostEnvironment) || e.Idle || e.PrivateKey != testKey(1) {
		t.Fatalf("connection of the computer %v", e)
	}
	r = s.Snapshot()
	i := slices.IndexFunc(r.Vpns, func(v *agentv1.Vpn) bool { return v.Id == ComputerVPNID })
	if i < 0 || r.Vpns[i].PrivateKey != "" || r.Vpns[i].PublicKey == "" || !slices.Contains(r.TunnelsOnly, HostEnvironment) {
		t.Fatalf("response %v", r)
	}

	// Direct Internet is not given back, whoever asks.
	refused := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: HostEnvironment})
	if refused.Error != "Cet ordinateur ne sort que par son réseau privé, fixé par l’administrateur." {
		t.Fatalf("refusal %q", refused.Error)
	}

	// A connection of the person given to the computer is erased.
	v := testVPN()
	v.Uses = []*agentv1.Use{{Environment: HostEnvironment, Required: true}, {Environment: "debian", Required: true}}
	if r := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}); r.Error != "" {
		t.Fatal(r.Error)
	}
	s.state.Vpns[0].Uses = v.Uses
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, e := range s.effective {
		if e.Id != ComputerVPNID && slices.ContainsFunc(e.Uses, hostUse) {
			t.Fatalf("a connection of the person carries the computer: %v", e)
		}
	}

	// No longer given: the computer goes out directly again, the former use
	// of the connection of the person not back, that of the islet kept.
	net = nil
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.find(ComputerVPNID) != nil || slices.Contains(d.only, HostEnvironment) {
		t.Fatalf("no longer given: %v %v", s.effective, d.only)
	}
	if slices.ContainsFunc(s.effective, func(e *agentv1.Vpn) bool { return Required(e, HostEnvironment) }) ||
		!slices.ContainsFunc(s.effective, func(e *agentv1.Vpn) bool { return Required(e, "debian") }) {
		t.Fatalf("uses after the network of the computer: %v", s.effective)
	}
}

// No connection of the person takes the identifier of the computer.
func TestComputerVPNIDReserved(t *testing.T) {
	if validID(ComputerVPNID) {
		t.Fatal("the identifier of the computer is valid for the state")
	}
}

// By IKEv2, the connection of the computer waits, kept within its tunnels,
// for a certificate of its key in force: none, another key, an expired or a
// malformed one lead to no tunnel. Its key and what the configuration
// carries beside the certificate never leave in a response.
func TestComputerNetworkIKEv2(t *testing.T) {
	d := &policyDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian", HostEnvironment}, d)
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	raw, err := NewComputerKey()
	if err != nil {
		t.Fatal(err)
	}
	key, request, err := ComputerKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, otherRequest, err := newComputerKey()
	if err != nil {
		t.Fatal(err)
	}
	ike := &ComputerIKEv2{ServerID: "vpn.example.org", CA: testCA, Algorithms: &ikealgo.Algorithms{Signatures: []string{"ecdsa-256-sha256"}}}
	net := &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:500", AllowedIPs: []string{"0.0.0.0/0"}, IKEv2: ike, SetBy: "par l’administrateur"}
	s.Computer = func() *ComputerNet { return net }
	public := func() *agentv1.Vpn {
		t.Helper()
		r := s.Snapshot()
		i := slices.IndexFunc(r.Vpns, func(v *agentv1.Vpn) bool { return v.Id == ComputerVPNID })
		if i < 0 || r.Vpns[i].Ikev2.GetPrivateKey() != "" || strings.Contains(r.String(), "PRIVATE KEY") {
			t.Fatalf("response %v", r.Vpns)
		}
		if got := r.Vpns[i].Ikev2.GetAlgorithms().GetSignatures(); !slices.Equal(got, ike.Algorithms.Signatures) {
			t.Fatalf("algorithms not told: %v", got)
		}
		return r.Vpns[i]
	}
	now := time.Now()
	until := now.Add(24 * time.Hour).Truncate(time.Second)
	cert := sign(t, request, now.Add(-time.Hour), until)
	for _, wait := range []struct {
		name, key, request, cert string
		until                    bool
	}{
		{name: "no key", cert: cert},
		{name: "no certificate", key: key, request: request},
		{name: "another key", key: key, request: request, cert: sign(t, otherRequest, now.Add(-time.Hour), until)},
		{name: "expired", key: key, request: request, cert: sign(t, request, now.Add(-2*time.Hour), now.Add(-time.Hour)), until: true},
		{name: "to come", key: key, request: request, cert: sign(t, request, now.Add(48*time.Hour), now.Add(72*time.Hour)), until: true},
		{name: "malformed", key: key, request: request, cert: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"},
	} {
		ike.PrivateKey, ike.Request, ike.Certificate = wait.key, wait.request, wait.cert
		if err := s.PolicyChanged(t.Context()); err != nil {
			t.Fatal(err)
		}
		if s.find(ComputerVPNID) != nil || !slices.Contains(d.only, HostEnvironment) {
			t.Fatalf("%s: effective %v, tunnels only %v", wait.name, s.effective, d.only)
		}
		if p := public(); p.Link != "off" || p.Ikev2.CertificateRequest != wait.request || (p.Ikev2.CertificateUntil != 0) != wait.until {
			t.Fatalf("%s: %v", wait.name, p)
		}
	}
	ike.PrivateKey, ike.Request = "", ""
	if _, _, err := s.OrgRequest(ComputerVPNID); err != errComputerKeyWaits {
		t.Fatalf("a request without a key: %v", err)
	}
	if _, err := s.CheckComputerCertificate([]byte(cert)); err != errComputerKeyWaits {
		t.Fatalf("a certificate without a key: %v", err)
	}

	ike.PrivateKey, ike.Request, ike.Certificate = key, request, cert
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	e := s.find(ComputerVPNID)
	if e == nil || !Required(e, HostEnvironment) || e.Idle || e.Ikev2.PrivateKey != key || e.Ikev2.Certificate != cert || e.Ikev2.Identity != "" || e.PrivateKey != "" {
		t.Fatalf("connection of the computer %v", e)
	}
	if p := public(); p.Ikev2.CertificateUntil != until.Unix() || p.PublicKey != "" {
		t.Fatalf("response %v", p)
	}
	// It expires while it is up: the connection stops at the next refresh,
	// the computer still kept; the clock set right, it comes back.
	ike.Certificate = sign(t, request, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if !s.computerTurned() || s.refresh(t.Context()) != nil || s.find(ComputerVPNID) != nil || !slices.Contains(s.tunnelsOnly(), HostEnvironment) || s.computerTurned() {
		t.Fatalf("expired: %v", s.effective)
	}
	ike.Certificate = cert
	if !s.computerTurned() || s.refresh(t.Context()) != nil || s.find(ComputerVPNID) == nil {
		t.Fatal("in force again, not back")
	}
	// Of WireGuard instead: nothing of IKEv2 left; and back.
	was := net
	net = &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:51820", ServerKey: testKey(2), AllowedIPs: []string{"0.0.0.0/0"},
		Addresses: []string{"10.8.0.12/32"}, PrivateKey: testKey(1), SetBy: "par l’administrateur"}
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e := s.find(ComputerVPNID); e == nil || e.Ikev2 != nil || e.PrivateKey != testKey(1) || s.computerTurned() {
		t.Fatalf("WireGuard after IKEv2: %v", e)
	}
	if _, err := s.CheckComputerCertificate([]byte(cert)); err == nil {
		t.Fatal("a certificate for WireGuard")
	}
	net = was
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e := s.find(ComputerVPNID); e == nil || e.Ikev2 == nil || e.PeerKey != "" || len(e.Addresses) != 0 {
		t.Fatalf("IKEv2 after WireGuard: %v", e)
	}
}

// spaceFiles is the space of a person, whose writes fail while full.
type spaceFiles struct {
	dirFiles
	full bool
}

func (f *spaceFiles) Write(name string, data []byte) error {
	if f.full {
		return errors.New("no space left")
	}
	return f.dirFiles.Write(name, data)
}

// computerUses tells how many uses of the computer, and of debian, the
// space holds on its disk.
func computerUses(t *testing.T, f personaldir.Files) (host, debian int) {
	t.Helper()
	data, err := f.Read(personalFile, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var state agentv1.StoredState
	if err := proto.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	count := func(uses []*agentv1.Use) {
		for _, u := range uses {
			if hostUse(u) {
				host++
			} else {
				debian++
			}
		}
	}
	for _, v := range state.Vpns {
		count(v.Uses)
	}
	for _, p := range state.Places {
		count(p.Uses)
	}
	return host, debian
}

// withGivenComputer is the service of a person whose two networks, one of
// the organisation and a connection without place, both carry the computer
// and debian; net is the network of the computer, none at first.
func withGivenComputer(t *testing.T) (s *Service, d *policyDriver, space *spaceFiles, place string, net **ComputerNet) {
	t.Helper()
	d = &policyDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian", HostEnvironment}, d)
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	space = &spaceFiles{dirFiles: dirFiles{t.TempDir()}}
	s.personal = space
	net = new(*ComputerNet)
	s.Computer = func() *ComputerNet { return *net }
	s.Given = func() []Given {
		return []Given{{Key: "bureau", Name: "Bureau", Endpoint: "bureau.example.org:51820", ServerKey: testVPN().PeerKey, AllowedIPs: []string{"10.0.0.0/8"}}}
	}
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	place = s.state.Places[0].Id
	uses := func() []*agentv1.Use {
		return []*agentv1.Use{{Environment: HostEnvironment, Required: true}, {Environment: "debian", On: true}}
	}
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "bureau", VpnAddresses: []string{"10.8.0.12/32"}},
		{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: uses()},
	} {
		if e := s.Call(t.Context(), r).Error; e != "" {
			t.Fatal(e)
		}
	}
	v := testVPN()
	v.AllowedIps, v.Dns, v.DnsDomains = []string{"192.168.50.0/24"}, nil, nil
	if e := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}).Error; e != "" {
		t.Fatal(e)
	}
	s.state.Vpns[1].Uses = uses()
	if err := errors.Join(s.save(), s.derive()); err != nil {
		t.Fatal(err)
	}
	if host, debian := computerUses(t, space); host != 2 || debian != 2 {
		t.Fatalf("uses at first: %d %d", host, debian)
	}
	return s, d, space, place, net
}

func ownNetwork() *ComputerNet {
	return &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:51820", ServerKey: testKey(2), AllowedIPs: []string{"0.0.0.0/0"},
		Addresses: []string{"10.8.0.13/32"}, PrivateKey: testKey(1), SetBy: "par votre organisation"}
}

// carried tells that a connection of the person carries the computer.
func carried(s *Service) bool {
	return slices.ContainsFunc(s.effective, func(e *agentv1.Vpn) bool { return e.Id != ComputerVPNID && slices.ContainsFunc(e.Uses, hostUse) })
}

// While the computer has its own network, no request gives it another one;
// what the open space gave it is erased at once and for good, the networks
// and the uses of the islets kept; the network gone, it may be given again.
func TestComputerUsesErased(t *testing.T) {
	s, _, space, place, net := withGivenComputer(t)
	*net = ownNetwork()
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if host, debian := computerUses(t, space); host != 0 || debian != 2 || carried(s) || len(s.state.Vpns) != 2 || len(s.state.Places) != 1 {
		t.Fatalf("erased: %d %d %v", host, debian, s.effective)
	}
	host := []*agentv1.Use{{Environment: HostEnvironment, On: true}, {Environment: "debian", On: true}}
	refusal := "Cet ordinateur a son propre réseau privé, fixé par votre organisation : il n’en utilise pas d’autre."
	for name, r := range map[string]*agentv1.Request{
		"network of the organisation": {Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: host},
		"connection of the person":    {Action: agentv1.Action_ACTION_SET_USES, Id: s.state.Vpns[1].Id, Uses: host},
		"turned on":                   {Action: agentv1.Action_ACTION_SET_ENABLED, Id: place, Environment: HostEnvironment, Enabled: true},
		"turned off":                  {Action: agentv1.Action_ACTION_SET_ENABLED, Id: place, Environment: HostEnvironment},
	} {
		if e := s.Call(t.Context(), r).Error; e != refusal {
			t.Fatalf("%s: %q", name, e)
		}
	}
	// A connection saved with uses takes none from the request.
	v := testVPN()
	v.Uses = host
	if e := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}).Error; e != "" {
		t.Fatal(e)
	}
	if n, _ := computerUses(t, space); n != 0 || carried(s) {
		t.Fatal("a saved connection carries the computer")
	}
	if e := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: host[1:]}).Error; e != "" {
		t.Fatalf("an islet refused: %s", e)
	}

	*net = nil
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(t.Context(), space); err != nil {
		t.Fatal(err)
	}
	if n, _ := computerUses(t, space); n != 0 || carried(s) {
		t.Fatal("the former uses came back")
	}
	if e := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: host}).Error; e != "" || !carried(s) {
		t.Fatalf("not given again: %q", e)
	}
}

// Closed when the computer gets its network, the space is erased of it when
// it opens, and stays so once that network is gone.
func TestComputerUsesErasedAtOpening(t *testing.T) {
	s, _, space, _, net := withGivenComputer(t)
	if err := s.Reload(t.Context(), personaldir.Closed{}); err != nil {
		t.Fatal(err)
	}
	*net = ownNetwork()
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if host, _ := computerUses(t, space); host != 2 {
		t.Fatal("a closed space written")
	}
	if err := s.Reload(t.Context(), space); err != nil {
		t.Fatal(err)
	}
	if host, debian := computerUses(t, space); host != 0 || debian != 2 || carried(s) {
		t.Fatalf("opened: %d %d", host, debian)
	}
	*net = nil
	for _, f := range []personaldir.Files{space, personaldir.Closed{}, space} {
		if err := errors.Join(s.PolicyChanged(t.Context()), s.Reload(t.Context(), f)); err != nil || carried(s) {
			t.Fatalf("back without the network: %v", err)
		}
	}
}

// Not saved, the erasure leaves the uses without effect, even once the
// network of the computer is gone, and is tried again until it is.
func TestComputerUsesErasedLater(t *testing.T) {
	refreshPeriod = 10 * time.Millisecond
	t.Cleanup(func() { refreshPeriod = 5 * time.Second })
	s, d, space, _, net := withGivenComputer(t)
	space.full = true
	*net = ownNetwork()
	// Something else to save fails too: the computer is kept all the same.
	given := s.Given()
	given[0].Name = "Bureaux"
	s.Given = func() []Given { return given }
	if err := s.PolicyChanged(t.Context()); err == nil {
		t.Fatal("a change not saved is not told")
	}
	if host, _ := computerUses(t, space); host != 2 || carried(s) || s.find(ComputerVPNID) == nil || !slices.Contains(d.only, HostEnvironment) {
		t.Fatalf("not saved: %d %v %v", host, s.effective, d.only)
	}
	*net = nil
	if err := s.PolicyChanged(t.Context()); err != nil || carried(s) {
		t.Fatalf("back while not erased: %v", err)
	}
	space.full = false
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for host := 2; host != 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		host, _ = computerUses(t, space)
		s.mu.Unlock()
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if host, debian := computerUses(t, space); host != 0 || debian != 2 || s.dropUnsaved {
		t.Fatalf("not erased later: %d %d", host, debian)
	}
}

// keyDriver notes the key of the computer in each configuration applied,
// empty without its connection, and whether the computer was kept.
type keyDriver struct {
	policyDriver
	keys []string
	kept bool
	fail bool
}

func (d *keyDriver) Apply(ctx context.Context, vpns []*agentv1.Vpn) error {
	key := ""
	for _, v := range vpns {
		if v.Id == ComputerVPNID {
			key = v.PrivateKey + v.Ikev2.GetPrivateKey()
		}
	}
	d.keys, d.kept = append(d.keys, key), d.kept && slices.Contains(d.only, HostEnvironment)
	if d.fail {
		return errors.New("VPN VM down")
	}
	return d.policyDriver.Apply(ctx, vpns)
}

// A new key of the computer: the VPN VM loses the tunnel, then gets it with
// the new key; of IKEv2, whose certificate is of the former, it gets none.
// Kept within its tunnels throughout, a VPN VM that fails included.
func TestComputerKeyChanged(t *testing.T) {
	d := &keyDriver{kept: true}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{HostEnvironment}, d)
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	net := ownNetwork()
	s.Computer = func() *ComputerNet { return net }
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.keys, d.kept, net.PrivateKey = nil, true, testKey(3)
	if err := s.ComputerKeyChanged(t.Context()); err != nil || !slices.Equal(d.keys, []string{"", testKey(3)}) || !d.kept {
		t.Fatalf("WireGuard: %v, keys %q, kept %v", err, d.keys, d.kept)
	}
	if !slices.Equal(net.Addresses, s.computerPublic().Addresses) {
		t.Fatal("the address is lost")
	}
	d.keys, d.fail, net.PrivateKey = nil, true, testKey(4)
	if err := s.ComputerKeyChanged(t.Context()); err == nil || slices.Contains(d.keys, testKey(3)) || !d.kept {
		t.Fatalf("VPN VM down: %v, keys %q, kept %v", err, d.keys, d.kept)
	}

	d.fail = false
	certified := func() *ComputerIKEv2 {
		raw, err := NewComputerKey()
		if err != nil {
			t.Fatal(err)
		}
		key, request, err := ComputerKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &ComputerIKEv2{ServerID: "vpn.example.org", CA: testCA, PrivateKey: key, Request: request,
			Certificate: sign(t, request, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))}
	}
	ike, next := certified(), certified()
	net = &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:500", AllowedIPs: []string{"0.0.0.0/0"}, IKEv2: ike}
	if err := s.PolicyChanged(t.Context()); err != nil || s.find(ComputerVPNID) == nil {
		t.Fatalf("IKEv2: %v", err)
	}
	d.keys, ike.PrivateKey, ike.Request = nil, next.PrivateKey, next.Request
	if err := s.ComputerKeyChanged(t.Context()); err != nil || !slices.Equal(d.keys, []string{"", ""}) || !d.kept {
		t.Fatalf("IKEv2: %v, %d configurations, kept %v", err, len(d.keys), d.kept)
	}
	if p := s.computerPublic(); p.Ikev2.CertificateUntil != 0 || p.Ikev2.CertificateRequest != next.Request {
		t.Fatalf("does not wait for its certificate: %v", p)
	}
	cert, err := s.CheckComputerCertificate([]byte(next.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	ike.Certificate = cert
	if err := s.PolicyChanged(t.Context()); err != nil || s.find(ComputerVPNID) == nil {
		t.Fatalf("enrolled again: %v", err)
	}
}

// Between the certificate of the configuration and the one installed on the
// spot, the connection uses the one in force that expires last, and changes
// by itself when that turns; none in force, it waits.
func TestComputerCertificateChosen(t *testing.T) {
	d := &policyDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{HostEnvironment}, d)
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	raw, err := NewComputerKey()
	if err != nil {
		t.Fatal(err)
	}
	key, request, err := ComputerKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, otherRequest, err := newComputerKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	short := sign(t, request, now.Add(-time.Hour), now.Add(time.Hour))
	long := sign(t, request, now.Add(-time.Hour), now.Add(2*time.Hour))
	expired := sign(t, request, now.Add(-2*time.Hour), now.Add(-time.Hour))
	early := sign(t, request, now.Add(48*time.Hour), now.Add(72*time.Hour))
	other := sign(t, otherRequest, now.Add(-time.Hour), now.Add(3*time.Hour))
	ike := &ComputerIKEv2{ServerID: "vpn.example.org", CA: testCA, PrivateKey: key, Request: request}
	s.Computer = func() *ComputerNet {
		return &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:500", AllowedIPs: []string{"0.0.0.0/0"}, IKEv2: ike, SetBy: "par votre organisation"}
	}
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, given, installed, want string }{
		{"installed alone", "", short, short},
		{"given longer", long, short, long},
		{"given shorter", short, long, long},
		{"longer one of another key", short, other, short},
		{"longer one to come", early, short, short},
		{"given expired", expired, short, short},
		{"none in force", expired, early, ""},
		{"back", "", long, long},
		{"malformed", "x", "y", ""},
	} {
		ike.Certificate, ike.Installed = c.given, c.installed
		// Seen by the refresh alone, as when time passes.
		if err := s.refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		e := s.find(ComputerVPNID)
		if (e != nil) != (c.want != "") || e.GetIkev2().GetCertificate() != c.want || !slices.Contains(s.tunnelsOnly(), HostEnvironment) || s.computerTurned() {
			t.Fatalf("%s: %v", c.name, e)
		}
	}
}
