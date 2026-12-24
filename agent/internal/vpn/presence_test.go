package vpn

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/probesign"
)

var testPin = strings.Repeat("ab", 32)

// A page proves the presence at a private address only, never asked by
// name to the network, with a key known (ARCHITECTURE.md 9.2).
func TestProofOf(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	signer := base64.StdEncoding.EncodeToString(public)
	for name, c := range map[string]struct {
		v    *agentv1.Vpn
		ok   bool
		addr string
		host string
	}{
		"everywhere":           {&agentv1.Vpn{ProbeUrl: "https://10.1.2.3/", ProbeFingerprint: testPin}, false, "", ""},
		"fingerprint":          {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_ONLY, ProbeUrl: "https://10.1.2.3/", ProbeFingerprint: testPin}, true, "10.1.2.3:443", "10.1.2.3"},
		"public address":       {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_ONLY, ProbeUrl: "https://192.0.2.3/", ProbeFingerprint: testPin}, false, "", ""},
		"name never learned":   {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_DIRECT, ProbeUrl: "https://intranet.example/", ProbeKey: testPin}, false, "", ""},
		"name learned":         {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_DIRECT, ProbeUrl: "https://Intranet.example:8443/", ProbeKey: testPin, ProbeAddress: "10.1.2.3"}, true, "10.1.2.3:8443", "intranet.example:8443"},
		"key not learned":      {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_DIRECT, ProbeUrl: "https://10.1.2.3/"}, false, "", ""},
		"learned key, office":  {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_ONLY, ProbeUrl: "https://10.1.2.3/", ProbeKey: testPin}, false, "", ""},
		"http without signer":  {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_ONLY, ProbeUrl: "http://10.1.2.3/", ProbeFingerprint: testPin}, false, "", ""},
		"signed http, address": {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_ONLY, ProbeUrl: "http://10.1.2.3:8080/sonde", ProbeSigner: signer}, true, "10.1.2.3:8080", "10.1.2.3:8080"},
		"signed http, name":    {&agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_DIRECT, ProbeUrl: "http://sonde.example/", ProbeSigner: signer, ProbeAddress: "192.168.4.5"}, true, "192.168.4.5:80", "192.168.4.5:80"},
	} {
		p, ok := proofOf(c.v)
		if ok != c.ok || ok && (p.address != c.addr || p.host != c.host) {
			t.Errorf("%s: %v %q %q", name, ok, p.address, p.host)
		}
	}
}

// presence counts a check only for the network it was tried on, tries
// three times after a change, then waits for the next, and checks again
// while proved.
func TestPresenceFollows(t *testing.T) {
	var mu sync.Mutex
	answer, started := true, 0
	release := make(chan struct{}, 8)
	woken := make(chan struct{}, 8)
	p := &presence{wake: func() { woken <- struct{}{} }, check: func(context.Context, proof) bool {
		mu.Lock()
		started++
		ok := answer
		mu.Unlock()
		<-release
		return ok
	}}
	pr := proof{url: "https://10.1.2.3/", address: "10.1.2.3:443", host: "10.1.2.3", https: true, pin: make([]byte, 32)}
	proofs := map[string]proof{"a": pr}
	wait := func() {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			p.mu.Lock()
			checking := p.states["a"] != nil && p.states["a"].checking
			p.mu.Unlock()
			if !checking {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("check never ends")
			}
		}
	}
	// Offline, nothing is tried.
	p.follow(proofs, false, nil, nil)
	if started != 0 {
		t.Fatal("tried without a network")
	}
	p.follow(proofs, true, nil, nil)
	release <- struct{}{}
	wait()
	<-woken
	if !p.verified("a") {
		t.Fatal("not proved")
	}
	// A check started before a change of network does not count.
	p.mu.Lock()
	p.states["a"].at = time.Now().Add(-recheckPresence)
	p.mu.Unlock()
	p.follow(proofs, true, nil, nil)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		mu.Lock()
		again := started == 2
		mu.Unlock()
		if again {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not checked again")
		}
	}
	p.moved()
	if p.verified("a") {
		t.Fatal("proved on another network")
	}
	release <- struct{}{}
	wait()
	if p.verified("a") {
		t.Fatal("a check of the former network counts")
	}
	// Three tries after the change, then nothing until the next.
	mu.Lock()
	answer = false
	mu.Unlock()
	for range presenceTries + 1 {
		p.mu.Lock()
		p.states["a"].at = time.Now().Add(-retryPresence)
		p.mu.Unlock()
		p.follow(proofs, true, nil, nil)
		select {
		case release <- struct{}{}:
		default:
		}
		wait()
	}
	mu.Lock()
	tried := started
	mu.Unlock()
	if tried != 2+presenceTries {
		t.Fatalf("%d checks", tried)
	}
	// Another proof starts again.
	other := pr
	other.address = "10.1.2.4:443"
	p.follow(map[string]proof{"a": other}, true, nil, nil)
	release <- struct{}{}
	wait()
	mu.Lock()
	defer mu.Unlock()
	if started != tried+1 {
		t.Fatal("a new proof is not tried")
	}
}

// proves asks the page by its address, without the name of the
// server in clear, and checks its key or its signature itself.
func TestCheckPresence(t *testing.T) {
	var mu sync.Mutex
	var sni, host string
	page := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		host = r.Host
		mu.Unlock()
		_, _ = w.Write([]byte("Intranet"))
	}))
	page.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		sni = hello.ServerName
		mu.Unlock()
		return nil, nil
	}}
	page.StartTLS()
	defer page.Close()
	sum := sha256.Sum256(page.Certificate().RawSubjectPublicKeyInfo)
	address := strings.TrimPrefix(page.URL, "https://")
	pr := proof{url: "https://intranet.example/", address: address, host: "intranet.example", https: true, pin: sum[:]}
	if !localTask().proves(context.Background(), pr) {
		t.Fatal("the page with its key does not prove")
	}
	mu.Lock()
	if sni != "" || host != "intranet.example" {
		t.Fatalf("server name %q in clear, host %q", sni, host)
	}
	mu.Unlock()
	pr.pin = make([]byte, 32)
	if localTask().proves(context.Background(), pr) {
		t.Fatal("another key proves")
	}

	public, private, _ := ed25519.GenerateKey(rand.Reader)
	signed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		challenge, ok := probesign.Challenge(r.URL.Query())
		if !ok {
			http.Error(w, "no challenge", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(probesign.Answer(ed25519.Sign(private, probesign.Message(r.Host, challenge))))
	}))
	defer signed.Close()
	address = strings.TrimPrefix(signed.URL, "http://")
	pr = proof{url: "http://sonde.example/", address: address, host: address, signer: public}
	if !localTask().proves(context.Background(), pr) {
		t.Fatal("the signed page does not prove")
	}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	private = stranger
	if localTask().proves(context.Background(), pr) {
		t.Fatal("another signature proves")
	}
}

// A connection for the office only has no tunnel: its destinations are
// shut away, directly by the network once proved, all of them, whatever
// their range, and shut again on another network.
func TestOfficeOnly(t *testing.T) {
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: fw, NetworkVM: true,
		UplinkAddress: func() string { return "192.168.1.20/24" },
		Upstream:      func() ([]string, []string) { return []string{"192.168.1.1"}, nil },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	var present atomic.Bool
	l.presence.check = func(context.Context, proof) bool { return present.Load() }
	v := &agentv1.Vpn{Id: "010203040506", Name: "Bureau", Reach: agentv1.Reach_REACH_OFFICE_ONLY,
		AllowedIps: []string{"10.20.0.0/16", "198.51.100.0/24"}, Dns: []string{"10.20.0.53"}, DnsDomains: []string{"entreprise.example"},
		ProbeUrl: "https://10.20.0.10/", ProbeFingerprint: testPin,
		Uses: []*agentv1.Use{{Environment: "debian", Required: true}}}
	if err := Validate(v); err != nil {
		t.Fatal(err)
	}
	l.SetTunnelsOnly([]string{"debian"})
	vpns := []*agentv1.Vpn{v}
	ctx := context.Background()
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Link != "away" || len(vm.config.GetTunnels()) != 0 {
		t.Fatalf("link %s, tunnels %v", v.Link, vm.config.GetTunnels())
	}
	env := fw.plans[len(fw.plans)-1].Environments[0]
	if !env.Closed || len(env.Internal) != 0 {
		t.Fatalf("away: %v", env)
	}
	if host := fw.plans[len(fw.plans)-1].Environments[1]; !slices.Equal(host.Probes, []string{"10.20.0.10:443"}) {
		t.Fatalf("probes of the computer %v", host.Probes)
	}
	// Proved: directly, all its destinations, its DNS directly.
	present.Store(true)
	waitPresence(t, l, vpns)
	if v.Link != "internal" {
		t.Fatalf("link %s at the office", v.Link)
	}
	env = fw.plans[len(fw.plans)-1].Environments[0]
	if env.Closed || !slices.Equal(env.Internal, []string{"10.20.0.0/16", "198.51.100.0/24"}) || len(env.Shut) != 0 {
		t.Fatalf("at the office: %v", env)
	}
	if !slices.ContainsFunc(env.Dns, func(r *fwvmv1.DnsRoute) bool { return r.Domain == "." && r.Internal && !r.Shut }) {
		t.Fatalf("names at the office: %v", env.Dns)
	}
	// Another network: away at once.
	present.Store(false)
	l.Moved()
	if err := l.Refresh(ctx, vpns); err != errNeedsApply {
		t.Fatalf("refresh after a change of network: %v", err)
	}
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Link != "away" || len(fw.plans[len(fw.plans)-1].Environments[0].Internal) != 0 {
		t.Fatalf("after a change of network: %s %v", v.Link, fw.plans[len(fw.plans)-1].Environments[0])
	}
}

// A connection directly at the office has its tunnel elsewhere, none once
// proved there.
func TestOfficeDirect(t *testing.T) {
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: fw, NetworkVM: true,
		UplinkAddress: func() string { return "192.168.1.20/24" },
		Upstream:      func() ([]string, []string) { return []string{"192.168.1.1"}, nil },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	var present atomic.Bool
	l.presence.check = func(context.Context, proof) bool { return present.Load() }
	v := testVPN()
	v.Id = "010203040506"
	v.Reach, v.ProbeUrl, v.ProbeKey, v.ProbeAddress = agentv1.Reach_REACH_OFFICE_DIRECT, "https://intranet.example/", testPin, "10.9.0.10"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	vpns := []*agentv1.Vpn{v}
	ctx := context.Background()
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if len(vm.config.GetTunnels()) != 1 || v.Link == "internal" {
		t.Fatal("no tunnel away from the office")
	}
	present.Store(true)
	waitPresence(t, l, vpns)
	if v.Link != "internal" || len(vm.config.GetTunnels()) != 0 || len(fw.plans[len(fw.plans)-1].TunnelServers) != 0 {
		t.Fatalf("at the office: link %s, tunnels %v, servers %v", v.Link, vm.config.GetTunnels(), fw.plans[len(fw.plans)-1].TunnelServers)
	}
	if !slices.Equal(fw.plans[len(fw.plans)-1].Environments[0].Internal, []string{"10.9.0.0/24"}) {
		t.Fatalf("destinations at the office %v", fw.plans[len(fw.plans)-1].Environments[0])
	}
}

// waitPresence refreshes until the presence changes the connections, then
// applies them.
func waitPresence(t *testing.T, l *Linux, vpns []*agentv1.Vpn) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		// Tried again at once, not after retryPresence.
		l.presence.mu.Lock()
		for _, s := range l.presence.states {
			if !s.checking && !s.verified {
				s.at, s.tries = time.Time{}, 0
			}
		}
		l.presence.mu.Unlock()
		if err := l.Refresh(context.Background(), vpns); err == errNeedsApply {
			if err := l.Apply(context.Background(), vpns); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("the presence changes nothing")
}

func TestValidateReach(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	signer := base64.StdEncoding.EncodeToString(public)
	office := func(edit func(*agentv1.Vpn)) *agentv1.Vpn {
		v := &agentv1.Vpn{Name: "Bureau", Reach: agentv1.Reach_REACH_OFFICE_ONLY, AllowedIps: []string{"10.20.0.0/16"}, ProbeUrl: "https://10.20.0.10/", ProbeFingerprint: testPin}
		edit(v)
		return v
	}
	direct := func(edit func(*agentv1.Vpn)) *agentv1.Vpn {
		v := testVPN()
		v.Reach, v.ProbeUrl = agentv1.Reach_REACH_OFFICE_DIRECT, "https://intranet.example/"
		edit(v)
		return v
	}
	for name, c := range map[string]struct {
		v  *agentv1.Vpn
		ok bool
	}{
		"office": {office(func(*agentv1.Vpn) {}), true},
		"office signed": {office(func(v *agentv1.Vpn) {
			v.ProbeUrl, v.ProbeFingerprint, v.ProbeSigner = "http://10.20.0.10:8080/", "", signer
		}), true},
		"office without proof":   {office(func(v *agentv1.Vpn) { v.ProbeFingerprint = "" }), false},
		"office by name":         {office(func(v *agentv1.Vpn) { v.ProbeUrl = "https://intranet.example/" }), false},
		"office, public page":    {office(func(v *agentv1.Vpn) { v.ProbeUrl = "https://192.0.2.10/" }), false},
		"office without page":    {office(func(v *agentv1.Vpn) { v.ProbeUrl, v.ProbeFingerprint = "", "" }), false},
		"direct, learned later":  {direct(func(*agentv1.Vpn) {}), true},
		"direct in http":         {direct(func(v *agentv1.Vpn) { v.ProbeUrl = "http://intranet.example/" }), false},
		"direct signed in http":  {direct(func(v *agentv1.Vpn) { v.ProbeUrl, v.ProbeSigner = "http://intranet.example/", signer }), true},
		"fingerprint in http":    {direct(func(v *agentv1.Vpn) { v.ProbeUrl, v.ProbeFingerprint = "http://10.9.0.10/", testPin }), false},
		"public address learned": {direct(func(v *agentv1.Vpn) { v.ProbeAddress = "192.0.2.10" }), false},
		"unknown reach":          {direct(func(v *agentv1.Vpn) { v.Reach = 7 }), false},
	} {
		if err := Validate(c.v); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// At the office, a page given by name is asked again to the DNS of its
// connection, directly, and followed to its new address without losing the
// presence; away from it, its name is never asked, nor its DNS opened.
func TestPresenceFollowsAMovedPage(t *testing.T) {
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: fw, NetworkVM: true,
		UplinkAddress: func() string { return "192.168.1.20/24" },
		Upstream:      func() ([]string, []string) { return []string{"192.168.1.1"}, nil },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	var mu sync.Mutex
	server, asked := "10.9.0.10", 0
	l.presence.check = func(_ context.Context, p proof) bool {
		mu.Lock()
		defer mu.Unlock()
		return p.address == server+":443"
	}
	l.presence.resolve = func(_ context.Context, p proof) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if p.name != "intranet.example" || p.resolver != "10.9.0.1:53" {
			t.Errorf("asked %q to %q", p.name, p.resolver)
		}
		return server, nil
	}
	v := testVPN()
	v.Id = "010203040506"
	v.Reach, v.ProbeUrl, v.ProbeKey, v.ProbeAddress = agentv1.Reach_REACH_OFFICE_DIRECT, "https://intranet.example/", testPin, "10.9.0.10"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	vpns := []*agentv1.Vpn{v}
	ctx := context.Background()
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	host := func() *fwvmv1.Environment { return fw.plans[len(fw.plans)-1].Environments[1] }
	if slices.Contains(host().Direct, "10.9.0.1:53") {
		t.Fatal("the DNS of the connection is open away from the office")
	}
	waitPresence(t, l, vpns)
	mu.Lock()
	if asked != 0 {
		t.Fatal("the name is asked before the presence is proved")
	}
	mu.Unlock()
	if v.Link != "internal" || !slices.Contains(host().Direct, "10.9.0.1:53") {
		t.Fatalf("at the office: %s, %v", v.Link, host().Direct)
	}
	// The server moves: found again by its DNS, still at the office.
	mu.Lock()
	server = "10.9.0.20"
	mu.Unlock()
	l.presence.mu.Lock()
	l.presence.states[v.Id].at = time.Now().Add(-recheckPresence)
	l.presence.mu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); v.ProbeAddress != "10.9.0.20"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the page moved is not followed")
		}
		if err := l.Refresh(ctx, vpns); err != nil && err != errNeedsApply {
			t.Fatal(err)
		}
	}
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatalf("presence lost with the page moved: %v", err)
	}
	if v.Link != "internal" {
		t.Fatalf("link %s after the move", v.Link)
	}
	// Another network, where the page does not answer: the DNS closes with
	// the presence.
	mu.Lock()
	server = "unreachable"
	mu.Unlock()
	l.Moved()
	if err := l.Refresh(ctx, vpns); err != errNeedsApply {
		t.Fatal(err)
	}
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(host().Direct, "10.9.0.1:53") {
		t.Fatal("the DNS of the connection stays open on another network")
	}
}

// A connection that carries everything, at the office: no tunnel, all the
// traffic of the islet by the network of the organisation, its names to
// its DNS directly.
func TestOfficeDirectCarriesEverything(t *testing.T) {
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: fw, NetworkVM: true,
		UplinkAddress: func() string { return "192.168.1.20/24" },
		Upstream:      func() ([]string, []string) { return []string{"192.168.1.1"}, nil },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	l.presence.check = func(context.Context, proof) bool { return true }
	v := testVPN()
	v.Id = "010203040506"
	v.AllowedIps = []string{"0.0.0.0/0"}
	v.Reach, v.ProbeUrl, v.ProbeKey, v.ProbeAddress = agentv1.Reach_REACH_OFFICE_DIRECT, "https://intranet.example/", testPin, "10.9.0.10"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	l.SetTunnelsOnly([]string{"debian"})
	vpns := []*agentv1.Vpn{v}
	if err := l.Apply(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	waitPresence(t, l, vpns)
	env := fw.plans[len(fw.plans)-1].Environments[0]
	if v.Link != "internal" || len(vm.config.GetTunnels()) != 0 || env.Closed || !slices.Equal(env.Internal, []string{"0.0.0.0/0"}) {
		t.Fatalf("at the office: %s, tunnels %v, %v", v.Link, vm.config.GetTunnels(), env)
	}
	if !slices.ContainsFunc(env.Dns, func(r *fwvmv1.DnsRoute) bool { return r.Domain == "." && r.Internal && r.Server == "10.9.0.1" }) {
		t.Fatalf("names at the office: %v", env.Dns)
	}
}

// Away from the office, a server at the address of the page, without the
// keys of the organisation, learns nothing of it: signed, neither its name
// nor the path of its page nor the software, in clear or in TLS; with the
// key of its certificate, no request at all (ARCHITECTURE.md 9.2).
func TestPresenceDisclosesNothing(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	signer := base64.StdEncoding.EncodeToString(public)
	var mu sync.Mutex
	var seen []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host+" "+r.URL.String()+" "+r.UserAgent())
		mu.Unlock()
		_, _ = w.Write([]byte("osixia-atoll-probe-v1 AAAA\n"))
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	for _, c := range []struct {
		name, url string
		server    *httptest.Server
	}{
		{"http", "http://sonde.acme.example/acme/presence?tenant=acme", plain},
		{"https", "https://sonde.acme.example/acme/presence?tenant=acme", secure},
	} {
		u, _ := url.Parse(c.server.URL)
		v := &agentv1.Vpn{Reach: agentv1.Reach_REACH_OFFICE_DIRECT, ProbeUrl: c.url, ProbeSigner: signer, ProbeAddress: "10.1.2.3"}
		p, ok := proofOf(v)
		if !ok {
			t.Fatalf("%s: no proof", c.name)
		}
		// The address of the test server in place of the private one.
		p.address, p.url, p.host = u.Host, strings.Replace(p.url, "10.1.2.3:"+map[bool]string{true: "443", false: "80"}[c.name == "https"], u.Host, 1), u.Host
		if localTask().proves(context.Background(), p) {
			t.Fatalf("%s: a server without the key proves", c.name)
		}
		mu.Lock()
		if len(seen) != 1 {
			t.Fatalf("%s: %d requests", c.name, len(seen))
		}
		for _, s := range seen {
			if strings.Contains(s, "acme") || strings.Contains(s, "Go-http-client") || !strings.Contains(s, " /?challenge=") {
				t.Errorf("%s: the server learned %q", c.name, s)
			}
		}
		seen = nil
		mu.Unlock()
	}
	// The key of the certificate is checked before the request: another
	// server receives none.
	address := strings.TrimPrefix(secure.URL, "https://")
	if localTask().proves(context.Background(), proof{url: "https://sonde.acme.example/acme/presence", address: address, host: "sonde.acme.example", https: true, pin: make([]byte, 32)}) {
		t.Fatal("another key proves")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 0 {
		t.Fatalf("another server received %v", seen)
	}
	// Signed, the page must be at the root of its address.
	v := &agentv1.Vpn{Name: "Bureau", Reach: agentv1.Reach_REACH_OFFICE_ONLY, AllowedIps: []string{"10.20.0.0/16"}, ProbeUrl: "http://10.20.0.10:8080/acme/presence", ProbeSigner: signer}
	if err := Validate(v); err == nil {
		t.Fatal("a signed page with a path is accepted at the office")
	}
}

// officeFixture is a computer proved at the office, its connection applied
// there, and present, the answer of its page.
func officeFixture(t *testing.T) (*Linux, *fakeFirewall, []*agentv1.Vpn, *atomic.Bool) {
	t.Helper()
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	fw := &fakeFirewall{}
	l := &Linux{Environments: []string{"debian"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: fw, NetworkVM: true,
		UplinkAddress: func() string { return "192.168.1.20/24" },
		Upstream:      func() ([]string, []string) { return []string{"192.168.1.1"}, nil },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	present := &atomic.Bool{}
	present.Store(true)
	l.presence.check = func(context.Context, proof) bool { return present.Load() }
	v := &agentv1.Vpn{Id: "010203040506", Name: "Bureau", Enabled: true, Reach: agentv1.Reach_REACH_OFFICE_ONLY,
		AllowedIps: []string{"10.20.0.0/16"}, ProbeUrl: "https://10.20.0.10/", ProbeFingerprint: testPin,
		Uses: []*agentv1.Use{{Environment: "debian"}}}
	vpns := []*agentv1.Vpn{v}
	if err := l.Apply(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	waitPresence(t, l, vpns)
	if v.Link != "internal" || fw.plans[len(fw.plans)-1].Presence != 1 || fw.plans[len(fw.plans)-1].PresenceMs == 0 {
		t.Fatalf("not at the office: %s, %v", v.Link, fw.plans[len(fw.plans)-1])
	}
	return l, fw, vpns, present
}

// A presence withdrawn while a plan that rests on it is being applied: the
// plan is made again without it, and nothing fails.
func TestPresenceWithdrawnDuringApply(t *testing.T) {
	l, fw, vpns, present := officeFixture(t)
	present.Store(false)
	fw.during = func(p *fwvmv1.Plan) error {
		if p.Presence != 0 {
			l.Moved()
			return fwvm.ErrWithdrawn
		}
		return nil
	}
	if err := l.Refresh(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	if last := fw.plans[len(fw.plans)-1]; !last.Closed || fw.cuts.Load() != 2 {
		t.Fatalf("plan %v, withdrawal %d", last, fw.cuts.Load())
	}
	if err := l.Refresh(context.Background(), vpns); err != errNeedsApply {
		t.Fatal(err)
	}
}

// A page that no longer answers withdraws the direct access at once, before
// the service is asked for a refresh, and a proof made again counts longer.
func TestPresenceLostCutsFirst(t *testing.T) {
	l, fw, vpns, present := officeFixture(t)
	woken := make(chan uint64, 1)
	recheck := func() {
		l.presence.mu.Lock()
		l.presence.states[vpns[0].Id].at = time.Now().Add(-recheckPresence)
		l.presence.states[vpns[0].Id].proved = time.Now().Add(-recheckPresence)
		l.presence.mu.Unlock()
		if left := l.Plan(vpns).PresenceMs; left > 30000 {
			t.Fatalf("an old proof counts %d ms", left)
		}
		if err := l.Refresh(context.Background(), vpns); err != nil && err != errNeedsApply {
			t.Fatal(err)
		}
	}
	l.Wake = func() { woken <- fw.cuts.Load() }
	recheck()
	for deadline := time.Now().Add(5 * time.Second); l.Plan(vpns).PresenceMs < 80000; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the presence proved again does not count longer")
		}
	}
	present.Store(false)
	recheck()
	select {
	case cut := <-woken:
		if cut != 2 {
			t.Fatalf("refresh asked before the cut (%d)", cut)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loss not told")
	}
}

// A change of network cuts the direct access while the service is busy, a
// DNS not answering, and a tunnel fallen closes before any name is asked.
func TestChangeOfNetworkWaitsForNothing(t *testing.T) {
	l, fw, _, _ := officeFixture(t)
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, l)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	done := make(chan struct{})
	go func() { s.NetworkChanged(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the change of network waits for the service")
	}
	s.mu.Unlock()
	if fw.cuts.Load() != 2 {
		t.Fatal("direct access not cut")
	}
}

func TestTunnelDownClosesBeforeNames(t *testing.T) {
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	asked := -1
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: fw, NetworkVM: true,
		UplinkAddress: func() string { return "192.168.1.20/24" },
		Upstream:      func() ([]string, []string) { return []string{"192.168.1.1"}, nil },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			if asked < 0 {
				asked = len(fw.plans)
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	l.clock.fallback = []string{"time.example.org"}
	v.Id, v.Endpoint = "010203040506", "vpn.example.org:51820"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	l.SetTunnelsOnly([]string{"debian"})
	vpns := []*agentv1.Vpn{v}
	if err := l.Apply(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	if err := l.Refresh(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	if fw.plans[len(fw.plans)-1].Environments[0].Closed {
		t.Fatal("closed with its tunnel up")
	}
	// Down, its name and those of the time servers due again.
	vm.handshakes[v.Id] = 0
	l.Retry()
	l.clock.at = time.Time{}
	asked = -1
	if err := l.Refresh(context.Background(), vpns); err != nil {
		t.Fatal(err)
	}
	if asked < 1 || !fw.plans[asked-1].Environments[0].Closed {
		t.Fatalf("a name asked before the plan that closes (%d)", asked)
	}
}
