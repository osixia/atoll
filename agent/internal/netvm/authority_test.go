package netvm

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

const (
	testPEAP     = netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP
	testMAC      = "52:54:00:12:34:56"
	testRadius   = "radius.example.org"
	enterpriseID = "111111111111"
)

func authorityRules(authority []byte, imposed bool) Rules {
	return Rules{OrgWiFis: []OrgWiFi{{Key: "bureau", SSID: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Method: testPEAP, Domain: testRadius, Authority: authority, Imposed: imposed}},
		Cable: &OrgCable{Imposed: imposed, Method: testPEAP, Domain: testRadius, Authority: authority}}
}

func signedIn(authority []byte) *netvmv1.Config {
	e := &netvmv1.Enterprise{Method: testPEAP, Identity: "camille", Password: "secret", Domain: testRadius, Authority: authority}
	return &netvmv1.Config{Connections: []*netvmv1.Connection{{Id: enterpriseID, Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Enterprise: e}},
		Wired: []*netvmv1.Wired{{Mac: testMAC, Enterprise: proto.Clone(e).(*netvmv1.Enterprise)}}}
}

// Both sides check the authority, with the secrets as with their marks.
func TestValidateAuthority(t *testing.T) {
	now := time.Now()
	good := authoritytest.Root(t, now, nil)
	m := &Manager{}
	for _, c := range []*netvmv1.Config{signedIn(good), signedIn(nil)} {
		if err := ValidateConfig(c); err != nil {
			t.Fatal(err)
		}
		if err := ValidateGiven(m.sent(c)); err != nil {
			t.Fatal(err)
		}
	}
	bad := authoritytest.Root(t, now, func(c *x509.Certificate) { c.IsCA = false })
	if c := signedIn(bad); ValidateConfig(c) == nil || ValidateGiven(m.sent(c)) == nil {
		t.Fatal("authority that is none accepted")
	}
	// The largest configuration fits in a frame.
	large := authoritytest.Root(t, now, func(c *x509.Certificate) { c.Subject.Organization = []string{strings.Repeat("a", 1800)} })
	if len(large) > policy.MaxAuthority || len(large) < policy.MaxAuthority-200 {
		t.Fatalf("authority of %d bytes", len(large))
	}
	c := &netvmv1.Config{}
	long := strings.Repeat("x", maxAccount)
	for i := range MaxConnections {
		c.Connections = append(c.Connections, &netvmv1.Connection{Id: fmt.Sprintf("%012x", i), Ssid: fmt.Appendf(nil, "%032d", i), Security: netvmv1.Security_SECURITY_ENTERPRISE,
			Enterprise: &netvmv1.Enterprise{Method: testPEAP, Identity: long, Password: long, Domain: testRadius, Authority: large}})
	}
	for i := range maxEthernet {
		c.Wired = append(c.Wired, &netvmv1.Wired{Mac: fmt.Sprintf("52:54:00:00:00:%02x", i), Enterprise: proto.Clone(c.Connections[0].Enterprise).(*netvmv1.Enterprise)})
	}
	if err := ValidateConfig(c); err != nil {
		t.Fatal(err)
	}
	if n := proto.Size(c); n > MaxFrame {
		t.Fatalf("%d bytes, more than a frame", n)
	}
}

// A saved password never goes to a server proved another way.
func TestAuthorityChanged(t *testing.T) {
	now := time.Now()
	one, two := authoritytest.Root(t, now, nil), authoritytest.Root(t, now, nil)
	for _, imposed := range []bool{false, true} {
		for name, next := range map[string][]byte{"another": two, "removed": nil} {
			c := signedIn(one)
			organize(c, authorityRules(one, imposed))
			if len(c.Connections) != 1 || len(c.Wired) != 1 || !c.Connections[0].Enterprise.FollowsPolicy {
				t.Fatal("login lost")
			}
			r := authorityRules(next, imposed)
			given := (&Manager{Config: Config{Rules: r}}).given(c)
			if len(given.Connections) != 0 || len(given.Wired) != 0 {
				t.Errorf("%s, imposed %v: login given to the VM", name, imposed)
			}
			organize(c, r)
			if len(c.Connections) != 0 || len(c.Wired) != 0 {
				t.Errorf("%s, imposed %v: login kept", name, imposed)
			}
		}
	}
}

// signIn signs in to the Wi-Fi and the cable of r at the server domain,
// and gives the manager with the refusal, the same for both.
func signIn(t *testing.T, r Rules, domain string) (*Manager, error) {
	t.Helper()
	m, vm, ctx := joined(t, func(m *Manager) { m.Config.Rules = r })
	vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: &netvmv1.Status{Generation: 1,
		Wifi: &netvmv1.Wifi{Present: true, Enabled: true}, Ethernet: []*netvmv1.Ethernet{{Mac: testMAC, Carrier: true, Enabled: true}}}}})
	for deadline := time.Now().Add(5 * time.Second); len(m.Status().GetEthernet()) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no card")
		}
	}
	login := &agentv1.EnterpriseLogin{Method: agentv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "camille", Password: "secret", Domain: domain}
	err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Bureau"), Hidden: true, Keep: true, Enterprise: login})
	if e := m.ConfigureEthernet(testMAC, &agentv1.WiredSettings{Enterprise: login}); (e == nil) != (err == nil) {
		t.Fatalf("Wi-Fi: %v, cable: %v", err, e)
	}
	return m, err
}

// saved is a manager that already holds signedIn(authority).
func saved(t *testing.T, r Rules, authority []byte) *Manager {
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb"), Rules: r}}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	m.config = signedIn(authority)
	return m
}

// The authority comes from the policy for its own server alone.
func TestJoinWithAuthority(t *testing.T) {
	ca := authoritytest.Root(t, time.Now(), nil)
	for domain, want := range map[string][]byte{testRadius: ca, "": ca, "autre.example.org": nil} {
		m, err := signIn(t, authorityRules(ca, false), domain)
		if err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		n, w := byName(m.config, "Bureau"), m.config.Wired
		m.mu.Unlock()
		if n == nil || !bytes.Equal(n.Enterprise.Authority, want) || len(w) != 1 || !bytes.Equal(w[0].Enterprise.Authority, want) {
			t.Fatalf("%q: %v %v", domain, n, w)
		}
	}
}

// Out of its dates, no sign-in and no password, and the person reads why.
func TestAuthorityExpired(t *testing.T) {
	now := time.Now()
	ca := authoritytest.Root(t, now, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) })
	if _, err := signIn(t, authorityRules(ca, true), testRadius); err == nil || !strings.Contains(err.Error(), "n’est plus valable") {
		t.Fatalf("expired: %v", err)
	}
	// Nor by choosing again a network already saved.
	m, _, ctx := joined(t, func(m *Manager) {
		m.Config.Rules = authorityRules(ca, true)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.load()
		m.config = signedIn(ca)
		m.config.Generation = 1
	})
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Bureau")}); err == nil || !strings.Contains(err.Error(), "n’est plus valable") {
		t.Fatalf("saved, expired: %v", err)
	}
	valid := authoritytest.Root(t, now, nil)
	for _, at := range []time.Time{now, now.Add(2 * time.Hour)} {
		m := saved(t, authorityRules(valid, true), valid)
		m.inRange, m.plugged = map[string]bool{"Bureau": true}, map[string]bool{testMAC: true}
		wifi := m.secret(&netvmv1.SecretRequest{Id: 1, Connection: enterpriseID}, at)
		cable := m.secret(&netvmv1.SecretRequest{Id: 2, Ethernet: testMAC}, at)
		if expired := !at.Equal(now); wifi.Refused != expired || cable.Refused != expired {
			t.Fatalf("expired %v: %v %v", expired, wifi.Refused, cable.Refused)
		}
	}
}

// In and out of the policy, the authority follows.
func TestAdoptAuthority(t *testing.T) {
	ca := authoritytest.Root(t, time.Now(), nil)
	m := saved(t, Rules{}, ca)
	w, err := m.SavedOrgWiFi([]byte("Bureau"))
	if err != nil || !bytes.Equal(w.Enterprise.Authority(), ca) {
		t.Fatalf("Wi-Fi: %+v %v", w, err)
	}
	if a, err := m.CardAuth(testMAC); err != nil || !bytes.Equal(a.Authority(), ca) {
		t.Fatalf("cable: %+v %v", a, err)
	}
}
