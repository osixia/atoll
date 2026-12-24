package netvm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

const (
	testTLS   = netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS
	otherCard = "52:54:00:12:34:57"
)

// testClient stands for the certificate of the computer and its TPM.
type testClient struct {
	mu     sync.Mutex
	key    *ecdsa.PrivateKey
	der    []byte
	fails  error
	before func()
	asked  int
}

func newTestClient(t *testing.T) *testClient {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testClient{key: key, der: authoritytest.Client(t, time.Now(), &key.PublicKey, nil)}
}

func (c *testClient) set(der []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.der = der
}

func (c *testClient) Certificate() ([]byte, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.der == nil {
		return nil, ""
	}
	return c.der, "poste.example.org"
}

func (c *testClient) Sign(digest []byte) ([]byte, error) {
	c.mu.Lock()
	c.asked++
	before, fails := c.before, c.fails
	c.mu.Unlock()
	if before != nil {
		before()
	}
	if fails != nil {
		return nil, fails
	}
	return ecdsa.SignASN1(rand.Reader, c.key, digest)
}

func tlsRules(imposed bool) Rules {
	return Rules{OrgWiFis: []OrgWiFi{{Key: "bureau", SSID: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Method: testTLS, Domain: testRadius, Imposed: imposed}},
		Cable: &OrgCable{Imposed: imposed, Method: testTLS, Domain: testRadius}}
}

// tlsManager is a manager whose policy has a Wi-Fi and the cables signed in
// to by certificate, the Wi-Fi in use and a card asked to sign in.
func tlsManager(t *testing.T) (m *Manager, client *testClient, wifi string) {
	t.Helper()
	client = newTestClient(t)
	m = &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb"), Rules: tlsRules(true)}, Client: client}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	n := byName(m.config, "Bureau")
	if n == nil || !n.Organization {
		t.Fatalf("not joined by itself: %v", m.config)
	}
	m.config.WifiEnabled = true
	m.activeID = n.Id
	m.followAsked(&netvmv1.Status{Ethernet: []*netvmv1.Ethernet{{Mac: testMAC, Carrier: true, Eapol: true}}})
	m.plugged = map[string]bool{testMAC: true, otherCard: true}
	return m, client, n.Id
}

// ask is what the VM gets for req, as signature answers it.
func ask(m *Manager, req *netvmv1.SignRequest, now time.Time) *netvmv1.Signature {
	id, allowed := m.admitSign(req, now)
	if !allowed {
		return &netvmv1.Signature{Request: req.Id, Refused: true}
	}
	return m.sign(req, id, func() time.Time { return now })
}

func digest() []byte {
	d := sha256.Sum256([]byte("poignée de main"))
	return d[:]
}

// The VM gets the certificate, never a secret nor a mark; nothing of it is
// kept with the connections.
func TestGivenByCertificate(t *testing.T) {
	m, client, id := tlsManager(t)
	stored := proto.Clone(m.config).(*netvmv1.Config)
	if err := ValidateConfig(stored); err != nil {
		t.Fatal(err)
	}
	if e := byName(stored, "Bureau").Enterprise; e.Certificate != nil || e.Identity != "" || len(stored.Wired) != 0 {
		t.Fatalf("kept: %v", stored)
	}
	given := m.sent(m.config)
	if err := ValidateGiven(given); err != nil {
		t.Fatal(err)
	}
	n := byName(given, "Bureau")
	if n.Id != id || string(n.Enterprise.Certificate) != string(client.der) || n.Enterprise.Identity != "poste.example.org" || n.Secret != nil || n.Enterprise.Domain != testRadius {
		t.Fatalf("Wi-Fi: %v", n)
	}
	if len(given.Wired) != 1 || given.Wired[0].Mac != testMAC || string(given.Wired[0].Enterprise.Certificate) != string(client.der) || given.Wired[0].Secret != nil {
		t.Fatalf("cards: %v", given.Wired)
	}
	// With the fixed address of the card, or the account of the person where
	// the policy only proposes.
	c := proto.Clone(m.config).(*netvmv1.Config)
	c.Wired = []*netvmv1.Wired{{Mac: testMAC, Address: &netvmv1.Static{Address: "192.0.2.10/24"}}}
	if w := m.sent(c).Wired; len(w) != 1 || w[0].Address == nil || w[0].Enterprise == nil {
		t.Fatalf("fixed address: %v", w)
	}
	proposed := tlsRules(false)
	m.ruled.Store(&proposed)
	c.Wired[0].Enterprise = &netvmv1.Enterprise{Method: testPEAP, Identity: "camille", Password: "secret", Domain: "ailleurs.example.org"}
	if w := m.sent(c).Wired; len(w) != 1 || w[0].Enterprise.Method != testPEAP {
		t.Fatalf("account of the person: %v", w)
	}
	imposed := tlsRules(true)
	m.ruled.Store(&imposed)
	// Neither without a certificate, nor once the policy asks for another
	// sign-in.
	client.set(nil)
	if given := m.sent(m.config); byName(given, "Bureau") != nil || len(given.Wired) != 0 {
		t.Fatalf("without a certificate: %v", given)
	}
	client.set(newTestClient(t).der)
	for name, r := range map[string]Rules{"none": {}, "account": authorityRules(nil, true)} {
		m.ruled.Store(&r)
		if given := m.sent(m.config); byName(given, "Bureau") != nil || len(given.Wired) != 0 {
			t.Fatalf("%s: %v", name, given)
		}
		c := proto.Clone(m.config).(*netvmv1.Config)
		if organize(c, r); byName(c, "Bureau") != nil {
			t.Fatalf("%s: kept %v", name, c)
		}
	}
}

// Both sides refuse what a sign-in by certificate never has.
func TestValidateByCertificate(t *testing.T) {
	m, _, _ := tlsManager(t)
	for name, edit := range map[string]func(n *netvmv1.Connection, w *netvmv1.Wired){
		"no certificate":  func(n *netvmv1.Connection, _ *netvmv1.Wired) { n.Enterprise.Certificate = nil },
		"bad certificate": func(n *netvmv1.Connection, _ *netvmv1.Wired) { n.Enterprise.Certificate = []byte("x") },
		"mark":            func(n *netvmv1.Connection, _ *netvmv1.Wired) { n.Secret = make([]byte, MarkSize) },
		"password":        func(n *netvmv1.Connection, _ *netvmv1.Wired) { n.Enterprise.Password = "secret" },
		"no domain":       func(n *netvmv1.Connection, _ *netvmv1.Wired) { n.Enterprise.Domain = "" },
		"no identity":     func(n *netvmv1.Connection, _ *netvmv1.Wired) { n.Enterprise.Identity = "" },
		"cable":           func(_ *netvmv1.Connection, w *netvmv1.Wired) { w.Enterprise.Certificate = nil },
		"cable, mark":     func(_ *netvmv1.Connection, w *netvmv1.Wired) { w.Secret = make([]byte, MarkSize) },
		"cable, domain":   func(_ *netvmv1.Connection, w *netvmv1.Wired) { w.Enterprise.Domain = "" },
	} {
		c := m.sent(m.config)
		edit(byName(c, "Bureau"), c.Wired[0])
		if ValidateGiven(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := signedIn(nil)
	c.Connections[0].Enterprise.Method = testTLS
	if ValidateConfig(c) == nil {
		t.Error("account kept with a certificate")
	}
	c = &netvmv1.Config{Wired: []*netvmv1.Wired{{Mac: testMAC, Enterprise: &netvmv1.Enterprise{Method: testTLS, Domain: testRadius}}}}
	if ValidateConfig(c) == nil {
		t.Error("cable by certificate kept")
	}
	request := func(r *netvmv1.SignRequest) error {
		return ValidateVM(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SignRequest{SignRequest: r}})
	}
	if err := request(&netvmv1.SignRequest{Id: 1, Connection: "0123456789ab", Digest: digest()}); err != nil {
		t.Error(err)
	}
	for name, r := range map[string]*netvmv1.SignRequest{
		"no id": {Connection: "0123456789ab", Digest: digest()}, "no network": {Id: 1, Digest: digest()},
		"two networks": {Id: 1, Connection: "0123456789ab", Ethernet: testMAC, Digest: digest()},
		"connection":   {Id: 1, Connection: "../x", Digest: digest()}, "card": {Id: 1, Ethernet: "AA:BB", Digest: digest()},
		"digest": {Id: 1, Connection: "0123456789ab", Digest: digest()[:20]}, "message": {Id: 1, Connection: "0123456789ab", Digest: make([]byte, 64)},
	} {
		if request(r) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, s := range map[string]*netvmv1.Signature{"empty": {}, "both": {Refused: true, Signature: []byte("x")}, "large": {Signature: make([]byte, maxSignature+1)}} {
		if ValidateSignature(s) == nil {
			t.Errorf("signature %s accepted", name)
		}
	}
}

// A signature only for a network of the policy, by certificate, being joined
// or in use, of a digest.
func TestSignOnlyWhenJoining(t *testing.T) {
	m, client, id := tlsManager(t)
	now := time.Now()
	wifi := &netvmv1.SignRequest{Id: 5, Connection: id, Digest: digest()}
	cable := &netvmv1.SignRequest{Id: 6, Ethernet: testMAC, Digest: digest()}
	for _, req := range []*netvmv1.SignRequest{wifi, cable} {
		s := ask(m, req, now)
		if s.Refused || s.Request != req.Id || ValidateSignature(s) != nil || !ecdsa.VerifyASN1(&client.key.PublicKey, digest(), s.Signature) {
			t.Fatalf("%v: %v", req, s)
		}
	}
	refused := func(name string, req *netvmv1.SignRequest) {
		t.Helper()
		now = now.Add(time.Hour)
		before := client.asked
		if s := ask(m, req, now); !s.Refused || s.Signature != nil || client.asked != before {
			t.Errorf("%s: %v", name, s)
		}
	}
	with := func(name string, req *netvmv1.SignRequest, change func() (back func())) {
		t.Helper()
		back := change()
		refused(name, req)
		back()
		now = now.Add(time.Hour)
		if s := ask(m, req, now); s.Refused {
			t.Fatalf("after %s: refused", name)
		}
	}
	rules := func(edit func(r *Rules)) func() func() {
		return func() func() {
			r := tlsRules(true)
			edit(&r)
			m.ruled.Store(&r)
			return func() { r := tlsRules(true); m.ruled.Store(&r) }
		}
	}
	state := func(edit func() func()) func() func() {
		return func() func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			back := edit()
			return func() { m.mu.Lock(); defer m.mu.Unlock(); back() }
		}
	}
	refused("digest of another size", &netvmv1.SignRequest{Id: 1, Connection: id, Digest: make([]byte, 48)})
	refused("unknown connection", &netvmv1.SignRequest{Id: 1, Connection: "0123456789ab", Digest: digest()})
	refused("card asked for nothing", &netvmv1.SignRequest{Id: 1, Ethernet: otherCard, Digest: digest()})
	with("not being joined", wifi, state(func() func() { m.activeID = ""; return func() { m.activeID = id } }))
	with("Wi-Fi off", wifi, state(func() func() { m.config.WifiEnabled = false; return func() { m.config.WifiEnabled = true } }))
	with("card off", cable, state(func() func() {
		m.config.EthernetDisabled = []string{testMAC}
		return func() { m.config.EthernetDisabled = nil }
	}))
	with("unplugged", cable, state(func() func() { m.plugged[testMAC] = false; return func() { m.plugged[testMAC] = true } }))
	with("account of the person", cable, state(func() func() {
		m.config.Wired = []*netvmv1.Wired{{Mac: testMAC, Enterprise: &netvmv1.Enterprise{Method: testPEAP}}}
		return func() { m.config.Wired = nil }
	}))
	with("Wi-Fi forbidden", wifi, rules(func(r *Rules) { r.ForbidWiFi = true }))
	with("cable forbidden", cable, rules(func(r *Rules) { r.ForbidCable = true }))
	with("Wi-Fi of the policy gone", wifi, rules(func(r *Rules) { r.OrgWiFis = nil }))
	with("cable of the policy gone", cable, rules(func(r *Rules) { r.Cable = nil }))
	with("another server", wifi, rules(func(r *Rules) { r.OrgWiFis[0].Domain = "autre.example.org" }))
	with("another sign-in", cable, rules(func(r *Rules) { r.Cable.Method = testPEAP }))
	ended := authoritytest.Root(t, now, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.Add(-2*time.Hour), now.Add(-time.Hour) })
	with("authority ended, cable", cable, rules(func(r *Rules) { r.Cable.Authority = ended }))
	der := client.der
	for _, req := range []*netvmv1.SignRequest{wifi, cable} {
		with("no certificate", req, func() func() { client.set(nil); return func() { client.set(der) } })
	}
	// What stops while the TPM works stops the answer.
	client.before = func() { client.set(nil) }
	if s := ask(m, wifi, now.Add(time.Hour)); !s.Refused || s.Signature != nil {
		t.Fatalf("certificate removed meanwhile: %v", s)
	}
	client.set(der)
	client.before, client.fails = nil, errors.New("busy")
	if s := ask(m, wifi, now.Add(time.Hour)); !s.Refused {
		t.Fatalf("TPM busy: %v", s)
	}
	if m.signs.signing != 0 {
		t.Fatalf("%d places not given back", m.signs.signing)
	}
}

func TestSignBudget(t *testing.T) {
	m, client, id := tlsManager(t)
	now := time.Now()
	req := &netvmv1.SignRequest{Id: 1, Connection: id, Digest: digest()}
	for i := range signBurst {
		if s := ask(m, req, now); s.Refused {
			t.Fatalf("%d refused", i)
		}
	}
	if !ask(m, req, now).Refused || client.asked != signBurst {
		t.Fatal("over budget")
	}
	// Neither another network nor a new start of the VM gives any back.
	m.secrets.started()
	if !ask(m, &netvmv1.SignRequest{Id: 2, Ethernet: testMAC, Digest: digest()}, now).Refused {
		t.Fatal("another network over budget")
	}
	now = now.Add(signEvery)
	if ask(m, req, now).Refused || !ask(m, req, now).Refused {
		t.Fatal("not one more after the wait")
	}
	// Two at once at most, whatever is left.
	now = now.Add(time.Hour)
	for i := range maxSigning + 1 {
		if _, ok := m.admitSign(req, now); ok != (i < maxSigning) {
			t.Fatalf("%d at once: %v", i+1, ok)
		}
	}
	// The journal: the first of a network, then a count each hour.
	var b signBudget
	if b.tell("a", now) != 1 || b.tell("a", now.Add(time.Minute)) != 0 || b.tell("b", now) != 1 || b.tell("a", now.Add(signToldEvery)) != 2 {
		t.Fatal("journal")
	}
}

// On the channel: the configuration follows the certificate and the cards
// that ask, and the VM gets its signature.
func TestCertificateFollowed(t *testing.T) {
	client := newTestClient(t)
	der := client.der
	client.der = nil
	m, vm, ctx := joined(t, func(m *Manager) { m.Config.Rules, m.Client = tlsRules(true), client })
	next := func(name string, ok func(c *netvmv1.Config) bool) *netvmv1.Config {
		t.Helper()
		for {
			select {
			case c := <-vm.configs:
				if ok(c) {
					return c
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("%s: no configuration", name)
			}
		}
	}
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Bureau")}); err != errNoCertificate {
		t.Fatalf("joined without a certificate: %v", err)
	}
	status := func(generation uint64, eapol bool, active string) {
		s := inRange(generation)
		s.GetStatus().Ethernet = []*netvmv1.Ethernet{{Mac: testMAC, Carrier: true, Eapol: eapol}}
		if active != "" {
			s.GetStatus().Active = &netvmv1.Active{Connection: active, State: netvmv1.ActiveState_ACTIVE_STATE_CONNECTING}
		}
		vm.send(s)
	}
	client.set(der)
	status(1, false, "")
	c := next("installed", func(c *netvmv1.Config) bool { return byName(c, "Bureau") != nil })
	if len(c.Wired) != 0 {
		t.Fatal("certificate given to a card whose network asks for nothing")
	}
	status(c.Generation, true, "")
	c = next("switch asking", func(c *netvmv1.Config) bool { return len(c.Wired) == 1 })
	// Once answered, the switch asks no more: the certificate stays.
	id := byName(c, "Bureau").Id
	status(c.Generation, false, id)
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SignRequest{SignRequest: &netvmv1.SignRequest{Id: 3, Connection: id, Digest: digest()}}})
	select {
	case s := <-vm.signed:
		if s.Refused || s.Request != 3 || !ecdsa.VerifyASN1(&client.key.PublicKey, digest(), s.Signature) {
			t.Fatalf("signature: %v", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no signature")
	}
	var card *agentv1.EthernetCard
	for _, e := range m.Snapshot().Ethernet {
		if e.Mac == testMAC {
			card = e
		}
	}
	if card == nil || !card.Certificate || card.AsksLogin {
		t.Fatalf("card shown: %v", card)
	}
	if err := m.Forget(id); err != ErrOrgImposed {
		t.Fatalf("imposed forgotten: %v", err)
	}
	client.set(nil)
	status(c.Generation, false, id)
	next("removed", func(c *netvmv1.Config) bool { return byName(c, "Bureau") == nil && len(c.Wired) == 0 })
}

// The interface never gives a sign-in by certificate, nor an account where
// the policy imposes one.
func TestNoCertificateFromTheInterface(t *testing.T) {
	client := newTestClient(t)
	m, _, ctx := joined(t, func(m *Manager) { m.Config.Rules, m.Client = tlsRules(true), client })
	login := func(method agentv1.EnterpriseMethod) *agentv1.EnterpriseLogin {
		return &agentv1.EnterpriseLogin{Method: method, Identity: "camille", Password: "secret", Domain: testRadius}
	}
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Ailleurs"), Hidden: true, Enterprise: login(agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS)}); err != errBadAccount {
		t.Fatalf("Wi-Fi: %v", err)
	}
	if err := m.ConfigureEthernet(testMAC, &agentv1.WiredSettings{Enterprise: login(agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS)}); err != errBadAccount {
		t.Fatalf("cable: %v", err)
	}
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Bureau"), Enterprise: login(agentv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP)}); err != errBadAccount {
		t.Fatalf("account: %v", err)
	}
}
