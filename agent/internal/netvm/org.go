package netvm

import (
	"bytes"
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
	// Method of an enterprise network, and what proves its server: Domain,
	// and Authority, its private authority in DER, nil for those of the
	// image. The account is the person's, or none with the certificate of the
	// computer (ENTERPRISE_METHOD_TLS, sign.go).
	Method    netvmv1.EnterpriseMethod
	Domain    string
	Authority []byte
	Imposed   bool
}

// OrgCable is how the cables sign in, given by the policy: the method
// and the proof of their server, the account being the person's.
type OrgCable struct {
	Imposed   bool
	Method    netvmv1.EnterpriseMethod
	Domain    string
	Authority []byte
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

// orgPassword is the password of the organisation, when it is the one the
// connection n joins by: imposed, or followed.
func (r Rules) orgPassword(n *netvmv1.Connection) (string, bool) {
	w := r.orgWiFi(n.Ssid)
	if w == nil || !w.Imposed && !n.Organization {
		return "", false
	}
	return w.Password, true
}

// orgWPA3 is Connection.wpa3_organization for password.
func orgWPA3(id, password string) []byte {
	h := sha256.Sum256([]byte(id + "\x00" + password))
	return h[:]
}

// provenWPA3 tells whether the connection n was joined by WPA3 with
// password, of the organisation.
func provenWPA3(n *netvmv1.Connection, password string) bool {
	return n.Security == netvmv1.Security_SECURITY_PERSONAL && bytes.Equal(n.Wpa3Organization, orgWPA3(n.Id, password))
}

// inheritWPA3 gives n, which replaces old under the same identifier, what
// old knows of WPA3: the password of the person changed, the network stays
// known; that of the organisation changed, it starts afresh, as nobody but
// the organisation may forget such a network.
func inheritWPA3(n, old *netvmv1.Connection) {
	n.Wpa3, n.Wpa3Organization = false, nil
	if n.Security != netvmv1.Security_SECURITY_PERSONAL || old.Security != n.Security {
		return
	}
	n.Wpa3Organization = old.Wpa3Organization
	proven := !old.Organization && old.Wpa3 || old.Organization && provenWPA3(old, old.Password)
	switch {
	case !n.Organization:
		n.Wpa3 = proven
	case proven && old.Password == n.Password:
		n.Wpa3Organization = orgWPA3(n.Id, n.Password)
	}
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

// A saved login never changes server, authority or authentication method. A
// new policy invalidates it only when the login follows that policy.
func invalidLogin(e *netvmv1.Enterprise, method netvmv1.EnterpriseMethod, domain string, authority []byte, imposed bool) bool {
	if e == nil {
		return false
	}
	if e.Method == method && e.Domain == domain && bytes.Equal(e.Authority, authority) {
		e.FollowsPolicy = true
		return false
	}
	return imposed || e.FollowsPolicy
}

// organize refreshes defaults without turning policy passwords into
// personal passwords. A forgotten proposal stays forgotten across a lock.
func organize(c *netvmv1.Config, r Rules) bool {
	before := proto.Clone(c)
	c.Proposed = slices.DeleteFunc(c.Proposed, func(key string) bool {
		return !slices.ContainsFunc(r.OrgWiFis, func(w OrgWiFi) bool { return w.Key == key })
	})
	c.Connections = slices.DeleteFunc(c.Connections, func(n *netvmv1.Connection) bool {
		w := r.orgWiFi(n.Ssid)
		if w == nil {
			return n.Organization
		}
		if w.Security != n.Security {
			return true
		}
		if n.Enterprise != nil {
			if invalidLogin(n.Enterprise, w.Method, w.Domain, w.Authority, w.Imposed) {
				return true
			}
			if n.Enterprise.FollowsPolicy {
				n.Hidden = w.Hidden
			}
		}
		return n.Organization && !w.Imposed && slices.Contains(c.Proposed, w.Key)
	})
	for _, w := range r.OrgWiFis {
		// An account is the person's to give; the certificate of the
		// computer asks nothing.
		if w.Security == netvmv1.Security_SECURITY_ENTERPRISE && !w.certificate() || !w.Imposed && slices.Contains(c.Proposed, w.Key) {
			continue
		}
		i := slices.IndexFunc(c.Connections, func(n *netvmv1.Connection) bool { return string(n.Ssid) == string(w.SSID) })
		n := &netvmv1.Connection{Id: orgID(w.Key), Ssid: w.SSID, Security: w.Security, Password: w.Password, Hidden: w.Hidden, Organization: true, Enterprise: w.byCertificate()}
		if i < 0 {
			if len(c.Connections) < MaxConnections {
				c.Connections = append(c.Connections, n)
			}
			continue
		}
		old := c.Connections[i]
		// A personal password stays local during a temporary lock. Only
		// the VM receives the imposed password (given).
		if !old.Organization && (!w.Imposed || old.Password != w.Password) {
			continue
		}
		n.Id, n.Address, n.Automatic = old.Id, old.Address, old.Automatic
		inheritWPA3(n, old)
		c.Connections[i] = n
	}
	if a := r.Cable; a != nil {
		c.Wired = slices.DeleteFunc(c.Wired, func(w *netvmv1.Wired) bool {
			if invalidLogin(w.Enterprise, a.Method, a.Domain, a.Authority, a.Imposed) {
				w.Enterprise = nil
			}
			return w.Enterprise == nil && w.Address == nil && !w.Automatic
		})
	}
	return !proto.Equal(before, c)
}

// certificate tells whether w is joined by the certificate of the computer.
func (w OrgWiFi) certificate() bool {
	return w.Security == netvmv1.Security_SECURITY_ENTERPRISE && w.Method == netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS
}

// byCertificate is the sign-in to w by the certificate of the computer, nil
// for another one.
func (w OrgWiFi) byCertificate() *netvmv1.Enterprise {
	if !w.certificate() {
		return nil
	}
	return &netvmv1.Enterprise{Method: w.Method, Domain: w.Domain, Authority: w.Authority, FollowsPolicy: true}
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
		if login.Enterprise != nil && (w.Imposed || login.Enterprise.Domain == "") {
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
// enterprise network, the method and the proof of the server alone.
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
			w.Security, w.Enterprise = policy.WiFiEnterprise, policyServer(n.Enterprise)
		default:
			return policy.OrgWiFi{}, errNotSaved
		}
		return w, nil
	}
	return policy.OrgWiFi{}, errNotSaved
}

// CardAuth is how the Ethernet card mac signs in (802.1X), as the policy
// describes it: the method and the proof of the server, never the account.
func (m *Manager) CardAuth(mac string) (policy.EnterpriseAuth, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	for _, w := range m.config.Wired {
		if w.Mac == mac && w.Enterprise != nil {
			return *policyServer(w.Enterprise), nil
		}
	}
	return policy.EnterpriseAuth{}, errNoAccount
}

// policyServer is the server of the login e as the policy describes it.
func policyServer(e *netvmv1.Enterprise) *policy.EnterpriseAuth {
	return &policy.EnterpriseAuth{Method: policyMethod(e.GetMethod()), Domain: e.GetDomain(), CA: policy.AuthorityPEM(e.GetAuthority())}
}

func policyMethod(m netvmv1.EnterpriseMethod) string {
	switch m {
	case netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS:
		return policy.MethodTTLS
	case netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS:
		return policy.MethodTLS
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
				// One joined by the certificate of the computer goes with the
				// policy, which alone lets the key sign for it.
				n.Organization = byCertificate(n.Enterprise)
				return nil
			}
		}
		return errNotSaved
	})
}

// ErrNotSaved is the refusal of a Wi-Fi network this computer has not saved.
func ErrNotSaved() error { return errNotSaved }
