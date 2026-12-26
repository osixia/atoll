package netvm

import (
	"context"
	"errors"
	"log"
	"reflect"
	"strings"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// What the interface asks of the cards of the VM (agentv1.Action), in the
// words of the person: the agent decides, the VM carries out.

// Messages of a refusal.
var (
	errNotStarted  = errors.New("Le réseau de cet ordinateur démarre. Réessayez dans quelques secondes.")
	errNotFound    = errors.New("Réseau introuvable. Actualisez la liste.")
	errNeedsSecret = errors.New("Saisissez le mot de passe du réseau.")
	errNeedsLogin  = errors.New("Ce réseau d’entreprise demande votre identifiant.")
	errUnsupported = errors.New("Les réseaux WEP ne sont pas sûrs et ne sont pas pris en charge.")
	ErrForbidden   = errors.New("Ce type de réseau n’est pas autorisé sur cet ordinateur.")
	ErrNoWiFi      = errors.New("Le Wi-Fi n’est pas autorisé sur cet ordinateur.")
	// The administrator sees what lacks (Response.network_certificate).
	errNoCertificate = errors.New("Cet ordinateur ne peut pas se connecter à ce réseau : il lui manque un certificat valable. Prévenez l’administrateur.")
	errRefused       = errors.New("Ce changement n’est pas accepté.")
	errBadPassword   = errors.New("Ce mot de passe ne peut pas être celui d’un Wi-Fi : il compte de 8 à 63 caractères.")
	errBadAccount    = errors.New("Vérifiez votre identifiant, votre mot de passe et le domaine du serveur.")
)

// Snapshot is the state of the cards for the interface, without any secret.
func (m *Manager) Snapshot() *agentv1.NetworkVm {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	r := &agentv1.NetworkVm{}
	bySSID := map[string]*netvmv1.Connection{}
	for _, n := range m.config.Connections {
		bySSID[string(n.Ssid)] = n
		w := m.rules().orgWiFi(n.Ssid)
		r.Saved = append(r.Saved, &agentv1.SavedWifi{Id: n.Id, Ssid: n.Ssid, Secured: n.Security != netvmv1.Security_SECURITY_OPEN && !byCertificate(n.Enterprise), Imposed: w != nil && w.Imposed && (n.Enterprise == nil || byCertificate(n.Enterprise))})
	}
	s := m.status
	if s == nil {
		return r
	}
	r.Connected = m.port != nil && s.Generation == m.config.Generation
	r.ConfigRefused = m.port != nil && !r.Connected && !m.configSent.IsZero() && time.Since(m.configSent) > refusedAfter
	refused := map[string]bool{}
	for _, id := range s.Refused {
		refused[id] = true
	}
	for id := range m.refused {
		refused[id] = true
	}
	if w := s.Wifi; w != nil {
		r.WifiPresent, r.WifiEnabled, r.WifiHardwareEnabled, r.Scanning = w.Present, w.Enabled, w.HardwareEnabled, w.Scanning
		listed := map[string]bool{}
		for _, n := range w.Networks {
			listed[string(n.Ssid)] = true
			r.Networks = append(r.Networks, m.network(n, bySSID[string(n.Ssid)], refused))
		}
		// The network joined, or being joined, stays listed even when the
		// latest search missed it.
		for _, c := range m.config.Connections {
			if listed[string(c.Ssid)] {
				continue
			}
			if a := s.Active; a != nil && a.Connection == c.Id || m.joining[c.Id] {
				r.Networks = append(r.Networks, m.network(&netvmv1.Network{Ssid: c.Ssid, Security: c.Security}, c, refused))
			}
		}
	}
	now := time.Now()
	for _, e := range s.Ethernet {
		r.Ethernet = append(r.Ethernet, m.ethernetCard(e, now))
	}
	r.Connectivity = agentv1.Connectivity(s.Connectivity)
	return r
}

// network is what the interface shows of a network in range, saved as c,
// nil for none. The caller holds m.mu.
func (m *Manager) network(n *netvmv1.Network, c *netvmv1.Connection, refused map[string]bool) *agentv1.WifiNetwork {
	r := &agentv1.WifiNetwork{Ssid: n.Ssid, Signal: n.Signal, Security: agentv1.WifiSecurity(n.Security),
		Weak: n.Security == netvmv1.Security_SECURITY_OPEN || n.Weak, Forbidden: m.forbidden(n)}
	if w := m.rules().orgWiFi(n.Ssid); w != nil {
		r.Organization, r.Imposed = true, w.Imposed
		r.Certificate = w.certificate() && (c == nil || byCertificate(c.Enterprise))
	}
	// A new network that refused the password tried, forgotten since.
	r.Failed = m.failedName[string(n.Ssid)]
	if c == nil {
		r.Refused = m.refusedName[string(n.Ssid)]
		return r
	}
	r.Saved, r.Refused = true, refused[c.Id]
	rules := m.rules()
	given := rules.wifiAddress(n.Ssid)
	address, fromMDM := rules.address(given, c.Address, c.Automatic)
	r.Address, r.AddressGiven, r.AddressClosed = wiredAddress(address), fromMDM, rules.addressRefusal(given) != nil
	if a := m.status.Active; a != nil && a.Connection == c.Id {
		r.Active = a.State == netvmv1.ActiveState_ACTIVE_STATE_CONNECTED
		r.Connecting = a.State == netvmv1.ActiveState_ACTIVE_STATE_CONNECTING
	}
	// From the moment the person asks, before the VM begins.
	r.Connecting = r.Connecting || m.joining[c.Id] && !r.Active
	r.Refused = r.Refused && !r.Connecting && !r.Active
	r.Failed = r.Failed && !r.Connecting && !r.Active
	r.NoAddress = m.noAddress[string(n.Ssid)] && !r.Connecting && !r.Active
	return r
}

// forbidden tells whether the configuration forbids joining the network
// n: open, of weak security, or WEP, never joined.
func (m *Manager) forbidden(n *netvmv1.Network) bool {
	switch {
	case n.Security == netvmv1.Security_SECURITY_UNSUPPORTED, m.rules().otherForbidden(n.Ssid):
		return true
	case n.Security == netvmv1.Security_SECURITY_OPEN:
		return m.rules().ForbidOpen
	}
	return n.Weak && m.rules().ForbidWeak
}

// PortalNetwork is the part of the current connection needed for the
// portal journal. It never contains an address or a connection profile.
type PortalNetwork struct {
	Medium string
	SSID   string
	Online bool
}

func (m *Manager) PortalNetwork() PortalNetwork {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.port == nil || m.config == nil || m.status == nil || m.status.Generation != m.config.Generation {
		return PortalNetwork{}
	}
	n := PortalNetwork{Medium: m.medium(), Online: online(m.status)}
	if id := m.status.Active.GetConnection(); n.Medium == WiFi && id != "" {
		for _, c := range m.config.Connections {
			if c.Id == id && len(c.Ssid) <= 32 {
				n.SSID = string(c.Ssid)
				break
			}
		}
	}
	return n
}

// PortalDetected only trusts a status from the current configuration.
func (m *Manager) PortalDetected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.port != nil && m.config != nil && m.status != nil && m.status.Generation == m.config.Generation &&
		m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_PORTAL
}

// PortalPending tells that the latest status, under an older generation,
// reported a portal and the VM has not answered the current configuration
// yet: a new rule is not the portal gone. Without the VM, nothing pends.
func (m *Manager) PortalPending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.port != nil && m.config != nil && m.status != nil && m.status.Generation < m.config.Generation &&
		m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_PORTAL
}

// CheckConnectivity repeats NetworkManager's test in the VM. Its
// regular, validated status reports the result.
func (m *Manager) CheckConnectivity(ctx context.Context) {
	_, _ = m.Run(ctx, func(c *netvmv1.Command) {
		c.Action = &netvmv1.Command_CheckConnectivity{CheckConnectivity: &netvmv1.CheckConnectivity{}}
	})
}

// Scan searches for the networks in range.
func (m *Manager) Scan(ctx context.Context) error {
	if m.rules().ForbidWiFi {
		return ErrNoWiFi
	}
	f, err := m.Run(ctx, func(c *netvmv1.Command) { c.Action = &netvmv1.Command_Scan{Scan: &netvmv1.Scan{}} })
	if err != nil {
		return errNotStarted
	}
	if f == netvmv1.Failure_FAILURE_NOT_FOUND {
		return errors.New("Pas de Wi-Fi sur cet ordinateur.")
	}
	return nil
}

// Disconnect leaves the Wi-Fi network in use.
func (m *Manager) Disconnect(ctx context.Context) error {
	if _, err := m.Run(ctx, func(c *netvmv1.Command) { c.Action = &netvmv1.Command_Disconnect{Disconnect: &netvmv1.Disconnect{}} }); err != nil {
		return errNotStarted
	}
	return nil
}

// Join joins a network: a saved one without secret, another with its
// password or account, saved first. It returns once the VM begins; the
// state then tells whether the network accepted, refused, or is out of
// reach.
func (m *Manager) Join(ctx context.Context, login *agentv1.WifiLogin) error {
	if m.rules().ForbidWiFi {
		return ErrNoWiFi
	}
	if login == nil || len(login.Ssid) == 0 || len(login.Ssid) > maxSSID {
		return errNotFound
	}
	rules := m.rules()
	if rules.otherForbidden(login.Ssid) {
		return rules.orgRefusal(ErrOnlyOrg)
	}
	org := rules.orgWiFi(login.Ssid)
	if e := login.Enterprise; e != nil && e.Method > agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS {
		return errBadAccount
	}
	// The computer signs in by itself: no account to give, a certificate
	// needed.
	certificate := org != nil && org.certificate() && login.Enterprise == nil
	if org != nil && org.certificate() && org.Imposed && login.Enterprise != nil {
		return errBadAccount
	}
	if org != nil && org.Imposed && org.Security != netvmv1.Security_SECURITY_ENTERPRISE && login.Password != "" {
		return rules.orgRefusal(errOrgPassword)
	}
	m.mu.Lock()
	m.load()
	var saved *netvmv1.Connection
	for _, n := range m.config.Connections {
		if string(n.Ssid) == string(login.Ssid) {
			saved = n
		}
	}
	var seen *netvmv1.Network
	if m.status != nil && m.status.Wifi != nil {
		for _, n := range m.status.Wifi.Networks {
			if string(n.Ssid) == string(login.Ssid) {
				seen = n
			}
		}
	}
	running := m.port != nil
	// WEP keeps its own words (connection).
	forbidden := seen != nil && seen.Security != netvmv1.Security_SECURITY_UNSUPPORTED && m.forbidden(seen) ||
		saved != nil && saved.Security == netvmv1.Security_SECURITY_OPEN && m.rules().ForbidOpen
	m.mu.Unlock()
	if !running {
		return errNotStarted
	}
	if forbidden {
		return ErrForbidden
	}
	// A network of the name of the organisation's, of another security:
	// another one, maybe a fake access point, never given its secrets.
	if org != nil && seen != nil && seen.Security != org.Security {
		return rules.orgRefusal(errOrgMismatch)
	}
	certificate = certificate && (saved == nil || byCertificate(saved.Enterprise))
	if certificate {
		if der, _ := m.clientCertificate(); der == nil {
			return errNoCertificate
		}
	}
	id := ""
	switch {
	case saved != nil && login.Password == "" && login.Enterprise == nil:
		if err := authorityInForce(saved.Enterprise, time.Now()); err != nil {
			return err
		}
		id = saved.Id
	case seen == nil && !login.Hidden && !login.Keep && !(org != nil && org.Hidden):
		return errNotFound
	default:
		useDefault := org != nil && login.Password == ""
		if org != nil {
			if e := login.Enterprise; e != nil && org.Security == netvmv1.Security_SECURITY_ENTERPRISE && org.Imposed && e.Domain != "" && (e.Domain != org.Domain || netvmv1.EnterpriseMethod(e.Method) != org.Method) {
				return errBadAccount
			}
			login = orgJoin(login, org)
		}
		var n *netvmv1.Connection
		if certificate {
			n = &netvmv1.Connection{Ssid: login.Ssid, Hidden: org.Hidden, Security: org.Security, Enterprise: org.byCertificate()}
		} else {
			var err error
			if n, err = connection(login, seen); err != nil {
				return err
			}
		}
		// Out of range too: what the person types never saves, under the
		// name of the organisation's network, another protection.
		if org != nil && n.Security != org.Security {
			return rules.orgRefusal(errOrgMismatch)
		}
		// Not in range: the rules judge it by the protection typed, until
		// the network shows its own.
		if seen == nil && m.forbidden(&netvmv1.Network{Ssid: n.Ssid, Security: n.Security}) {
			return ErrForbidden
		}
		n.Organization = useDefault && (n.Enterprise == nil || certificate)
		if e := n.Enterprise; e != nil && org != nil {
			// The private authority comes from the policy alone, for its
			// own server: another one the person types keeps to those of
			// the image.
			if e.Domain == org.Domain && e.Method == org.Method {
				e.Authority, e.FollowsPolicy = org.Authority, true
			}
		}
		if err := authorityInForce(n.Enterprise, time.Now()); err != nil {
			return err
		}
		// Tried first: kept only once the network accepts it.
		var err error
		if id, err = m.save(n, true, &rules); err != nil {
			log.Printf("netvm: connection: %v", err)
			return errRefused
		}
	}
	m.mu.Lock()
	delete(m.refused, id)
	delete(m.refusedName, string(login.Ssid))
	delete(m.failedName, string(login.Ssid))
	delete(m.noAddress, string(login.Ssid))
	if m.joining == nil {
		m.joining = map[string]bool{}
	}
	m.joining[id] = true
	m.mu.Unlock()
	// The answer of the VM comes after its 45 s at most: the interface
	// follows the state meanwhile.
	m.joins.Add(1)
	go func() {
		defer m.joins.Done()
		connect := func() (netvmv1.Failure, error) {
			return m.Run(context.WithoutCancel(ctx), func(c *netvmv1.Command) {
				c.Action = &netvmv1.Command_Connect{Connect: &netvmv1.Connect{Connection: id}}
			})
		}
		before := m.rules().wifiAddress(login.Ssid)
		f, err := connect()
		// The MDM changed the address meanwhile: the VM left the network to
		// take it, which says nothing of the password. Once more.
		if err == nil && f != netvmv1.Failure_FAILURE_UNSPECIFIED && f != netvmv1.Failure_FAILURE_REFUSED && !reflect.DeepEqual(before, m.rules().wifiAddress(login.Ssid)) {
			f, err = connect()
		}
		// Accepted, the password is kept, even when the network gives no
		// address, the sign-in done; otherwise the former one comes back, or
		// the new network is forgotten.
		// One typed by its name is kept unless the network refuses its
		// password: out of range, it is joined once in range.
		kept := login.Keep && err == nil && f != netvmv1.Failure_FAILURE_REFUSED
		if err == nil && (f == netvmv1.Failure_FAILURE_UNSPECIFIED || f == netvmv1.Failure_FAILURE_NO_ADDRESS) || kept {
			m.Confirm(id)
		} else {
			m.Revert(id)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.joining, id)
		if err == nil && f == netvmv1.Failure_FAILURE_REFUSED {
			if m.refused == nil {
				m.refused = map[string]bool{}
			}
			if m.refusedName == nil {
				m.refusedName = map[string]bool{}
			}
			m.refused[id], m.refusedName[string(login.Ssid)] = true, true
		} else if err == nil && f == netvmv1.Failure_FAILURE_NO_ADDRESS {
			if m.noAddress == nil {
				m.noAddress = map[string]bool{}
			}
			m.noAddress[string(login.Ssid)] = true
		} else if err == nil && f != netvmv1.Failure_FAILURE_UNSPECIFIED && f != netvmv1.Failure_FAILURE_NOT_FOUND {
			if m.failedName == nil {
				m.failedName = map[string]bool{}
			}
			m.failedName[string(login.Ssid)] = true
		}
	}()
	return nil
}

// connection is the connection to the network seen, or to a hidden one,
// with the secrets of login.
func connection(login *agentv1.WifiLogin, seen *netvmv1.Network) (*netvmv1.Connection, error) {
	n := &netvmv1.Connection{Ssid: login.Ssid, Hidden: seen == nil && login.Hidden}
	security := netvmv1.Security_SECURITY_OPEN
	switch {
	case seen != nil:
		security = seen.Security
	case login.Enterprise != nil:
		security = netvmv1.Security_SECURITY_ENTERPRISE
	case login.Password != "":
		security = netvmv1.Security_SECURITY_PERSONAL
	}
	n.Security = security
	switch security {
	case netvmv1.Security_SECURITY_OPEN:
	case netvmv1.Security_SECURITY_PERSONAL:
		if login.Password == "" {
			return nil, errNeedsSecret
		}
		n.Password = login.Password
	case netvmv1.Security_SECURITY_ENTERPRISE:
		e := login.Enterprise
		if e == nil {
			return nil, errNeedsLogin
		}
		n.Enterprise = &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod(e.Method), Identity: strings.TrimSpace(e.Identity), Password: e.Password, Domain: e.Domain}
	default:
		return nil, errUnsupported
	}
	// Checked as the VM would, to say what is wrong rather than refuse.
	if err := secrets(n); err != nil {
		if security == netvmv1.Security_SECURITY_PERSONAL {
			return nil, errBadPassword
		}
		return nil, errBadAccount
	}
	return n, nil
}

// ConfigureWiFi gives the saved network ssid a fixed address, or takes it
// back to the automatic (w), then joins it again.
func (m *Manager) ConfigureWiFi(ctx context.Context, ssid []byte, w *agentv1.WiredSettings) error {
	if w == nil || w.Enterprise != nil || w.ForgetLogin || (w.Address == nil) == !w.Automatic {
		return errRefused
	}
	var address *netvmv1.Static
	if w.Address != nil {
		var err error
		if address, err = staticOf(w.Address); err != nil {
			return err
		}
	}
	err := m.change(func(c *netvmv1.Config) error {
		for _, n := range c.Connections {
			if string(n.Ssid) == string(ssid) {
				given := m.rules().wifiAddress(ssid)
				if err := m.rules().addressRefusal(given); err != nil {
					return err
				}
				n.Address, n.Automatic = address, address == nil && given != nil
				return nil
			}
		}
		return errNotFound
	})
	if err != nil {
		return err
	}
	// Out of range, it is kept for when it comes back.
	if err := m.Join(ctx, &agentv1.WifiLogin{Ssid: ssid}); err != nil && err != errNotFound {
		return err
	}
	return nil
}
