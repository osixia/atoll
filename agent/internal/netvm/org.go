package netvm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The Wi-Fi networks and the cable of the organisation (policy
// wifiNetworks, cableAccount), which the rules carry: osixia-atoll-agent writes them
// in the store as the policy says (organize), so that the VM receives them
// as any other, and keeps the person from changing what is imposed.

// OrgWiFi is a Wi-Fi network of the organisation, checked by the policy.
type OrgWiFi struct {
	// Key is its key in the policy.
	Key      string
	SSID     []byte
	Hidden   bool
	Security netvmv1.Security
	// Password of a personal network.
	Password string
	// Method and Domain of an enterprise network: the account is the
	// person's.
	Method  netvmv1.EnterpriseMethod
	Domain  string
	Imposed bool
}

// OrgCable is how the cables sign in, imposed by the policy: the method
// and the domain of their server, the account being the person's.
type OrgCable struct {
	Method netvmv1.EnterpriseMethod
	Domain string
}

// Messages of a refusal, each said by who decided it (orgRefusal).
var (
	ErrOnlyOrg     = errors.New(onlyOrgText(policy.SetByAdministrator))
	ErrOrgImposed  = errors.New(orgImposedText(policy.SetByAdministrator))
	errOrgMismatch = errors.New(orgMismatchText(policy.SetByAdministrator))
	errOrgPassword = errors.New(orgPasswordText(policy.SetByAdministrator))
)

func onlyOrgText(by string) string {
	return "Seuls les Wi-Fi préréglés " + by + " sont autorisés sur cet ordinateur."
}

func orgImposedText(by string) string {
	return "Ce Wi-Fi est réglé " + by + " : il ne peut pas être oublié."
}

func orgMismatchText(by string) string {
	return "Ce Wi-Fi porte le nom d’un Wi-Fi préréglé " + by + ", mais n’est pas protégé de la même façon : il n’est pas rejoint."
}

func orgPasswordText(by string) string {
	return "Ce Wi-Fi est réglé " + by + " : son mot de passe ne se change pas ici."
}

// orgRefusal is err, one of the refusals above, said « par votre
// organisation » when the MDM locks the setting it comes from
// (ARCHITECTURE.md 8.2): networkKinds for ErrOnlyOrg, wifiNetworks for
// the others; errors.Is still finds err.
func (r Rules) orgRefusal(err error) error {
	switch err {
	case ErrOnlyOrg:
		return policy.Refused(err, r.OnlyOrgBy, onlyOrgText(r.OnlyOrgBy))
	case ErrOrgImposed:
		return policy.Refused(err, r.OrgBy, orgImposedText(r.OrgBy))
	case errOrgMismatch:
		return policy.Refused(err, r.OrgBy, orgMismatchText(r.OrgBy))
	case errOrgPassword:
		return policy.Refused(err, r.OrgBy, orgPasswordText(r.OrgBy))
	}
	return err
}

// orgWiFi is the network of the organisation named ssid, nil for none.
func (r Rules) orgWiFi(ssid []byte) *OrgWiFi {
	for i := range r.OrgWiFis {
		if string(r.OrgWiFis[i].SSID) == string(ssid) {
			return &r.OrgWiFis[i]
		}
	}
	return nil
}

// otherForbidden tells whether the rules keep off the network named ssid,
// not the organisation's.
func (r Rules) otherForbidden(ssid []byte) bool { return r.OnlyOrg && r.orgWiFi(ssid) == nil }

// orgID is the identifier of the connection of an imposed network of the
// organisation, the same at each start.
func orgID(key string) string {
	sum := sha256.Sum256([]byte("osixia-atoll/netvm/org/" + key))
	return hex.EncodeToString(sum[:6])
}

// organize brings the configuration c to the rules r and tells whether it
// changed:
//   - an imposed open or personal network, as the policy gives it, in
//     place of the person's of the same name, marked; one marked that the
//     policy no longer imposes leaves, its password with it;
//   - a proposed one, added once: the person's then;
//   - an enterprise network, and the cards that sign in, with the method and
//     the domain of the policy, the account of the person kept.
func organize(c *netvmv1.Config, r Rules) bool {
	before := proto.Clone(c)
	imposed := map[string]bool{}
	for _, w := range r.OrgWiFis {
		if w.Imposed && w.Security != netvmv1.Security_SECURITY_ENTERPRISE {
			imposed[string(w.SSID)] = true
		}
	}
	// One the policy no longer imposes goes, its password with it; one it
	// now proposes stays, the person's then, as it was: its password, its
	// fixed address.
	proposed := map[string]bool{}
	for _, w := range r.OrgWiFis {
		if !w.Imposed && w.Security != netvmv1.Security_SECURITY_ENTERPRISE {
			proposed[string(w.SSID)] = true
		}
	}
	c.Connections = slices.DeleteFunc(c.Connections, func(n *netvmv1.Connection) bool {
		if !n.Organization || imposed[string(n.Ssid)] {
			return false
		}
		if proposed[string(n.Ssid)] {
			n.Organization = false
			return false
		}
		return true
	})
	for _, w := range r.OrgWiFis {
		i := slices.IndexFunc(c.Connections, func(n *netvmv1.Connection) bool { return string(n.Ssid) == string(w.SSID) })
		switch {
		case w.Security == netvmv1.Security_SECURITY_ENTERPRISE:
			if i >= 0 {
				n := c.Connections[i]
				if n.Security == netvmv1.Security_SECURITY_ENTERPRISE && n.Enterprise != nil {
					n.Enterprise.Method, n.Enterprise.Domain = w.Method, w.Domain
					n.Hidden = n.Hidden || w.Hidden
				} else {
					// Saved otherwise, it is no longer the network the
					// organisation describes: the person gives her account.
					c.Connections = slices.Delete(c.Connections, i, i+1)
				}
			}
		case w.Imposed:
			n := &netvmv1.Connection{Id: orgID(w.Key), Ssid: w.SSID, Security: w.Security, Password: w.Password, Hidden: w.Hidden, Organization: true}
			if i >= 0 {
				old := c.Connections[i]
				// The fixed address is the person's, on this network.
				n.Id, n.Wpa3, n.Address = old.Id, old.Wpa3 && old.Security == w.Security && w.Security == netvmv1.Security_SECURITY_PERSONAL, old.Address
				c.Connections[i] = n
			} else if len(c.Connections) < MaxConnections {
				c.Connections = append(c.Connections, n)
			}
		case !slices.Contains(c.Proposed, w.Key):
			c.Proposed = append(c.Proposed, w.Key)
			if i < 0 && len(c.Connections) < MaxConnections {
				id, err := newID()
				if err != nil {
					continue
				}
				c.Connections = append(c.Connections, &netvmv1.Connection{Id: id, Ssid: w.SSID, Security: w.Security, Password: w.Password, Hidden: w.Hidden})
			}
		}
	}
	// A key the policy no longer gives may come again: proposed anew then.
	c.Proposed = slices.DeleteFunc(c.Proposed, func(key string) bool {
		return !slices.ContainsFunc(r.OrgWiFis, func(w OrgWiFi) bool { return w.Key == key })
	})
	if r.Cable != nil {
		for _, w := range c.Wired {
			if w.Enterprise != nil {
				w.Enterprise.Method, w.Enterprise.Domain = r.Cable.Method, r.Cable.Domain
			}
		}
	}
	return !proto.Equal(before, c)
}

// orgLogin gives the account the person typed for the card the method and
// the domain of the policy, whatever the interface sent.
func orgLogin(e *netvmv1.Enterprise, method netvmv1.EnterpriseMethod, domain string) {
	if e != nil {
		e.Method, e.Domain = method, domain
	}
}

// orgJoin is what the person asks to join the network of the organisation
// w, as the policy describes it: hidden if it is, an enterprise one with
// its method and domain, a proposed one with its password when she gives
// none.
func orgJoin(login *agentv1.WifiLogin, w *OrgWiFi) *agentv1.WifiLogin {
	login = proto.Clone(login).(*agentv1.WifiLogin)
	login.Hidden = login.Hidden || w.Hidden
	switch w.Security {
	case netvmv1.Security_SECURITY_ENTERPRISE:
		if login.Enterprise != nil {
			login.Enterprise.Method, login.Enterprise.Domain = agentv1.EnterpriseMethod(w.Method), w.Domain
		}
	case netvmv1.Security_SECURITY_PERSONAL:
		if login.Password == "" {
			login.Password = w.Password
		}
	}
	return login
}

// Messages of a refusal to add a network to the policy.
var (
	errNotSaved  = errors.New("Ce Wi-Fi n’est pas enregistré sur cet ordinateur : rejoignez-le d’abord.")
	errNoAccount = errors.New("Cette prise ne se connecte pas avec un identifiant.")
)

// SavedOrgWiFi is the saved network ssid as the policy describes it
// (policy.OrgWiFi), its password from the store: osixia-atoll-agent adds it to the
// policy itself, the password never passing through the interface. Of an
// enterprise network, the method and the domain alone.
func (m *Manager) SavedOrgWiFi(ssid []byte) (policy.OrgWiFi, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	for _, n := range m.config.Connections {
		if string(n.Ssid) != string(ssid) {
			continue
		}
		// A password being tried is not yet one the network accepted.
		if _, tried := m.trying[n.Id]; tried {
			return policy.OrgWiFi{}, errNotSaved
		}
		w := policy.OrgWiFi{SSID: string(n.Ssid), Hidden: n.Hidden}
		switch n.Security {
		case netvmv1.Security_SECURITY_OPEN:
			w.Security = policy.WiFiOpen
		case netvmv1.Security_SECURITY_PERSONAL:
			w.Security, w.Password = policy.WiFiPersonal, n.Password
		case netvmv1.Security_SECURITY_ENTERPRISE:
			w.Security, w.Enterprise = policy.WiFiEnterprise, &policy.EnterpriseAuth{Method: policyMethod(n.Enterprise.GetMethod()), Domain: n.Enterprise.GetDomain()}
		default:
			return policy.OrgWiFi{}, errNotSaved
		}
		return w, nil
	}
	return policy.OrgWiFi{}, errNotSaved
}

// CardAuth is how the Ethernet card mac signs in (802.1X), as the policy
// describes it: the method and the domain, never the account.
func (m *Manager) CardAuth(mac string) (policy.EnterpriseAuth, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	for _, w := range m.config.Wired {
		if w.Mac == mac && w.Enterprise != nil {
			return policy.EnterpriseAuth{Method: policyMethod(w.Enterprise.Method), Domain: w.Enterprise.Domain}, nil
		}
	}
	return policy.EnterpriseAuth{}, errNoAccount
}

func policyMethod(m netvmv1.EnterpriseMethod) string {
	if m == netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS {
		return policy.MethodTTLS
	}
	return policy.MethodPEAP
}

// ReleaseOrgWiFi makes the saved Wi-Fi network ssid, given by the policy,
// this computer's own again, its password and its fixed address kept,
// before the policy stops giving it (ACTION_RELEASE_NETWORK): organize then
// keeps it as the person's rather than forgetting it.
func (m *Manager) ReleaseOrgWiFi(ssid []byte) error {
	return m.change(func(c *netvmv1.Config) error {
		for _, n := range c.Connections {
			if string(n.Ssid) == string(ssid) {
				n.Organization = false
				return nil
			}
		}
		return errNotSaved
	})
}

// ErrNotSaved is the refusal of a Wi-Fi network this computer has not saved.
func ErrNotSaved() error { return errNotSaved }
