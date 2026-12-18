package netvm

import (
	"errors"
	"slices"
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

var orgRules = Rules{OrgWiFis: []OrgWiFi{
	{Key: "maison", SSID: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "mot de passe", Imposed: true},
	{Key: "gare", SSID: []byte("Gare"), Security: netvmv1.Security_SECURITY_OPEN},
	{Key: "bureau", SSID: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Domain: "radius.exemple.fr", Imposed: true},
}}

func byName(c *netvmv1.Config, ssid string) *netvmv1.Connection {
	for _, n := range c.Connections {
		if string(n.Ssid) == ssid {
			return n
		}
	}
	return nil
}

// The store follows the policy: the imposed network as it says, in place
// of the person's, the proposed one added once, the enterprise one with
// its method and domain; an imposed network the policy leaves goes, its
// password with it, a proposed one stays the person's.
func TestOrganize(t *testing.T) {
	c := &netvmv1.Config{Connections: []*netvmv1.Connection{
		{Id: "aaaaaaaaaaaa", Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "le sien", Wpa3: true},
		{Id: "bbbbbbbbbbbb", Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE,
			Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "anne", Password: "secret", Domain: "faux.exemple.fr"}},
	}, Wired: []*netvmv1.Wired{{Mac: "00:00:5e:00:53:10", Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "anne", Password: "secret", Domain: "faux.exemple.fr"}}}}
	r := orgRules
	r.Cable = &OrgCable{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Domain: "radius.exemple.fr"}
	if !organize(c, r) {
		t.Fatal("unchanged")
	}
	if n := byName(c, "Maison"); n.Id != "aaaaaaaaaaaa" || n.Password != "mot de passe" || !n.Organization || !n.Wpa3 {
		t.Fatalf("imposed: %v", n)
	}
	if n := byName(c, "Gare"); n == nil || n.Organization || !slices.Contains(c.Proposed, "gare") {
		t.Fatalf("proposed: %v %v", n, c.Proposed)
	}
	if e := byName(c, "Bureau").Enterprise; e.Domain != "radius.exemple.fr" || e.Method != netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS || e.Identity != "anne" {
		t.Fatalf("enterprise: %v", e)
	}
	if e := c.Wired[0].Enterprise; e.Domain != "radius.exemple.fr" || e.Identity != "anne" {
		t.Fatalf("cable: %v", e)
	}
	if err := ValidateConfig(c); err != nil {
		t.Fatal(err)
	}
	if organize(c, r) {
		t.Fatal("changed again")
	}
	// The person forgot the proposed network: it does not come back.
	c.Connections = slices.DeleteFunc(c.Connections, func(n *netvmv1.Connection) bool { return string(n.Ssid) == "Gare" })
	if organize(c, r) || byName(c, "Gare") != nil {
		t.Fatal("forgotten network back")
	}
	// The policy no longer gives them.
	organize(c, Rules{})
	if byName(c, "Maison") != nil || byName(c, "Bureau") == nil || len(c.Proposed) != 0 {
		t.Fatalf("left: %v", c)
	}
}

// What the VM receives, and what the person may do, with the networks of
// the organisation: the imposed one joined without password and never
// forgotten, the enterprise one with the method and domain of the policy,
// one of its name but another security refused, the others off when only
// the organisation's are allowed.
func TestOrgNetworks(t *testing.T) {
	r := orgRules
	r.OnlyOrg = true
	m, vm, ctx := joined(t, func(m *Manager) { m.Config.Rules = r })
	shown := map[string]*agentv1.WifiNetwork{}
	for _, n := range m.Snapshot().Networks {
		shown[string(n.Ssid)] = n
	}
	if n := shown["Maison"]; !n.Organization || !n.Imposed || !n.Saved || n.Forbidden {
		t.Fatalf("imposed: %v", n)
	}
	if n := shown["Gare"]; !n.Organization || n.Imposed || n.Forbidden {
		t.Fatalf("proposed: %v", n)
	}
	if n := shown["Vieille box"]; !n.Forbidden || n.Organization {
		t.Fatalf("other: %v", n)
	}
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Vieille box"), Password: "correct horse"}); err != ErrOnlyOrg {
		t.Fatalf("other joined: %v", err)
	}
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Ailleurs"), Password: "correct horse", Hidden: true}); err != ErrOnlyOrg {
		t.Fatalf("other hidden joined: %v", err)
	}
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Maison"), Password: "un autre"}); err != errOrgPassword {
		t.Fatalf("imposed password changed: %v", err)
	}
	var id string
	for _, s := range m.Snapshot().Saved {
		if string(s.Ssid) == "Maison" {
			id = s.Id
			if !s.Imposed {
				t.Fatal("saved not imposed")
			}
		}
	}
	if err := m.Forget(id); err != ErrOrgImposed {
		t.Fatalf("imposed forgotten: %v", err)
	}
	// Given to the VM without the marks of osixia-atoll-agent.
	m.mu.Lock()
	config := m.config
	m.mu.Unlock()
	given := m.given(config)
	if len(given.Proposed) != 0 || slices.ContainsFunc(given.Connections, func(n *netvmv1.Connection) bool { return n.Organization }) {
		t.Fatalf("marks given: %v", given)
	}
	// The account of the person, with the method and the domain of the
	// policy whatever the interface sent.
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Bureau"), Enterprise: &agentv1.EnterpriseLogin{Identity: "anne", Password: "secret", Domain: "faux.exemple.fr"}}); err != nil {
		t.Fatal(err)
	}
	for c := range vm.configs {
		if n := byName(c, "Bureau"); n != nil {
			if e := n.Enterprise; e.Domain != "radius.exemple.fr" || e.Method != netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS || e.Identity != "anne" {
				t.Fatalf("enterprise: %v", e)
			}
			break
		}
	}
	<-vm.commands
}

// A network of the name of the organisation's but of another security is
// not given the secrets of the person.
func TestOrgNetworkOfAnotherSecurity(t *testing.T) {
	r := Rules{OrgWiFis: []OrgWiFi{{Key: "maison", SSID: []byte("Maison"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Domain: "radius.exemple.fr", Imposed: true}}}
	m, _, ctx := joined(t, func(m *Manager) { m.Config.Rules = r })
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Maison"), Enterprise: &agentv1.EnterpriseLogin{Identity: "anne", Password: "secret"}}); err != errOrgMismatch {
		t.Fatalf("joined: %v", err)
	}
}

// What the policy takes of a saved network: not a password still being
// tried; of a card, the method and the domain, never the account.
func TestSavedForThePolicy(t *testing.T) {
	m := &Manager{Config: Config{Store: t.TempDir() + "/network.pb"}}
	id, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "correct horse"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SavedOrgWiFi([]byte("Maison")); err != errNotSaved {
		t.Fatalf("tried password given: %v", err)
	}
	m.Confirm(id)
	if w, err := m.SavedOrgWiFi([]byte("Maison")); err != nil || w.Password != "correct horse" || w.Security != "personal" {
		t.Fatalf("saved: %+v %v", w, err)
	}
	m.mu.Lock()
	m.config.Wired = []*netvmv1.Wired{{Mac: "00:00:5e:00:53:10", Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Identity: "anne", Password: "secret", Domain: "radius.exemple.fr"}}}
	m.mu.Unlock()
	if a, err := m.CardAuth("00:00:5e:00:53:10"); err != nil || a.Method != "ttls" || a.Domain != "radius.exemple.fr" {
		t.Fatalf("card: %+v %v", a, err)
	}
}

// Proposed, imposed, then proposed again: the computer keeps the network,
// its password and the fixed address the person gave it.
func TestImposedThenProposed(t *testing.T) {
	address := &netvmv1.Static{Address: "192.0.2.10/24", Gateway: "192.0.2.1"}
	w := OrgWiFi{Key: "maison", SSID: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "mot de passe"}
	proposed := Rules{OrgWiFis: []OrgWiFi{w}}
	w.Imposed = true
	imposed := Rules{OrgWiFis: []OrgWiFi{w}}
	c := &netvmv1.Config{}
	organize(c, proposed)
	organize(c, imposed)
	byName(c, "Maison").Address = address
	if !organize(c, proposed) {
		t.Fatal("unchanged")
	}
	if n := byName(c, "Maison"); n == nil || n.Organization || n.Password != "mot de passe" || n.Address.GetAddress() != "192.0.2.10/24" {
		t.Fatalf("proposed again: %v", n)
	}
	if err := ValidateConfig(c); err != nil {
		t.Fatal(err)
	}
	// No longer in the policy: the person's, kept.
	organize(c, Rules{})
	if n := byName(c, "Maison"); n == nil || n.Password != "mot de passe" {
		t.Fatalf("left: %v", n)
	}
}

// Out of range, a network of the name of the organisation's is not saved
// with another protection, which would keep its mark.
func TestOrgNetworkOfAnotherSecurityOutOfRange(t *testing.T) {
	r := Rules{OrgWiFis: []OrgWiFi{{Key: "loin", SSID: []byte("Loin"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "mot de passe", Imposed: true}}}
	m, _, ctx := joined(t, func(m *Manager) { m.Config.Rules = r })
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: []byte("Loin"), Hidden: true, Keep: true, Enterprise: &agentv1.EnterpriseLogin{Method: agentv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "anne", Password: "secret", Domain: "radius.example.org"}}); err != errOrgMismatch {
		t.Fatalf("joined: %v", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := byName(m.config, "Loin"); n != nil && n.Security != netvmv1.Security_SECURITY_PERSONAL {
		t.Fatalf("saved: %v", n)
	}
}

// Each refusal of the Wi-Fi of the organisation says who decided it: the
// administrator, or the organisation for a lock of its MDM, never its name.
func TestOrgRefusalSaysWho(t *testing.T) {
	admin := Rules{OrgBy: policy.SetByAdministrator, OnlyOrgBy: policy.SetByAdministrator}
	for _, err := range []error{ErrOnlyOrg, ErrOrgImposed, errOrgMismatch, errOrgPassword} {
		if got := admin.orgRefusal(err); got != err {
			t.Fatalf("by the administrator: %v", got)
		}
	}
	mdm := Rules{OrgBy: policy.SetByOrganization, OnlyOrgBy: policy.SetByOrganization}
	for err, want := range map[error]string{
		ErrOnlyOrg:     "Seuls les Wi-Fi préréglés par votre organisation sont autorisés sur cet ordinateur.",
		ErrOrgImposed:  "Ce Wi-Fi est réglé par votre organisation : il ne peut pas être oublié.",
		errOrgMismatch: "Ce Wi-Fi porte le nom d’un Wi-Fi préréglé par votre organisation, mais n’est pas protégé de la même façon : il n’est pas rejoint.",
		errOrgPassword: "Ce Wi-Fi est réglé par votre organisation : son mot de passe ne se change pas ici.",
	} {
		if got := mdm.orgRefusal(err); !errors.Is(got, err) || got.Error() != want {
			t.Fatalf("by the organisation: %v", got)
		}
	}
	// Each by its own setting: only networkKinds locked.
	if got := (Rules{OnlyOrgBy: policy.SetByOrganization}).orgRefusal(ErrOrgImposed); got != ErrOrgImposed {
		t.Fatalf("wifiNetworks not locked: %v", got)
	}
}
