package netvm

import (
	"path/filepath"
	"testing"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

func TestNetworkTrialsProposalAfterRestart(t *testing.T) {
	first, second := dirFiles{t.TempDir()}, dirFiles{t.TempDir()}
	store := filepath.Join(t.TempDir(), "network.pb")
	open := func(files dirFiles, password string) *Manager {
		t.Helper()
		m := &Manager{Config: Config{Store: store}}
		if err := m.Reload(files); err != nil {
			t.Fatal(err)
		}
		if err := m.SetRules(t.Context(), Rules{OrgWiFis: []OrgWiFi{{Key: "bureau", SSID: []byte("Bureau"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: password}}}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := open(first, "premier exemple")
	id, err := m.Save(&netvmv1.Connection{Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "choix personnel"}, true)
	if err != nil {
		t.Fatal(err)
	}
	m.Confirm(id)
	open(second, "premier exemple")
	check := func(files dirFiles, want string) {
		t.Helper()
		m := open(files, "second exemple")
		m.inRange = map[string]bool{"Bureau": true}
		n := byName(m.sent(m.config), "Bureau")
		if n == nil {
			t.Fatal("proposal lost")
		}
		s := m.secret(&netvmv1.SecretRequest{Id: 1, Connection: n.Id}, time.Now())
		if s.Password != want || ValidateSecret(s, n) != nil {
			t.Fatal("wrong password for this account after restart")
		}
	}
	check(second, "second exemple")
	check(first, "choix personnel")
}

// The new policy is visible before a stale VM request arrives, while
// the stored connections still contain the original credentials.
func TestNetworkTrialsEnterpriseDuringRuleChange(t *testing.T) {
	m, ids := secretManager(t)
	const mac = "00:00:5e:00:53:10"
	m.inRange = map[string]bool{"Bureau": true}
	m.plugged = map[string]bool{mac: true}
	e := byName(m.config, "Bureau").Enterprise
	m.config.Wired = []*netvmv1.Wired{{Mac: mac, Enterprise: e}}
	check := func(wifi, cable bool) {
		t.Helper()
		w := m.secret(&netvmv1.SecretRequest{Id: 1, Connection: ids["Bureau"]}, time.Now())
		c := m.secret(&netvmv1.SecretRequest{Id: 2, Ethernet: mac}, time.Now())
		if w.Refused == wifi || c.Refused == cable || (w.AccountPassword != "") != wifi || (c.AccountPassword != "") != cable {
			t.Fatalf("expected wifi %t cable %t", wifi, cable)
		}
	}
	check(true, true)
	rule := OrgWiFi{SSID: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Method: e.Method, Domain: "other.example.org", Imposed: true}
	m.ruled.Store(&Rules{OrgWiFis: []OrgWiFi{rule}})
	check(false, true)
	rule.Domain = e.Domain
	m.ruled.Store(&Rules{OrgWiFis: []OrgWiFi{rule}, Cable: &OrgCable{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Domain: e.Domain, Imposed: true}})
	check(true, false)
}

func TestNetworkTrialsStalePasswordReply(t *testing.T) {
	m, ids := secretManager(t)
	m.inRange = map[string]bool{"Maison": true}
	before := byName(m.sent(m.config), "Maison")
	old := m.secret(&netvmv1.SecretRequest{Id: 1, Connection: ids["Maison"]}, time.Now())
	id, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: before.Security, Password: "nouvel exemple"}, true)
	if err != nil {
		t.Fatal(err)
	}
	after := byName(m.sent(m.config), "Maison")
	fresh := m.secret(&netvmv1.SecretRequest{Id: 2, Connection: id}, time.Now())
	if old.Refused || fresh.Refused || ValidateSecret(old, before) != nil || ValidateSecret(fresh, after) != nil {
		t.Fatal("current credentials refused")
	}
	if ValidateSecret(old, after) == nil || ValidateSecret(fresh, before) == nil {
		t.Fatal("reply valid across password change")
	}
	m.Revert(id)
	restored := byName(m.sent(m.config), "Maison")
	if ValidateSecret(old, restored) != nil || ValidateSecret(fresh, restored) == nil {
		t.Fatal("rollback retained new password")
	}
}

func TestNetworkTrialsRoamingBetweenSavedNetworks(t *testing.T) {
	m, ids := secretManager(t)
	given := m.sent(m.config)
	visit := func(here, away string) {
		t.Helper()
		m.inRange = map[string]bool{here: true}
		s := m.secret(&netvmv1.SecretRequest{Id: 1, Connection: ids[here]}, time.Now())
		if s.Refused || ValidateSecret(s, byName(given, here)) != nil {
			t.Fatal("current network unavailable")
		}
		other := m.secret(&netvmv1.SecretRequest{Id: 2, Connection: ids[away]}, time.Now())
		if !other.Refused || other.Password != "" {
			t.Fatal("password released outside coverage")
		}
	}
	visit("Maison", "Ailleurs")
	visit("Ailleurs", "Maison")
	visit("Maison", "Ailleurs")
}
