package netvm

import (
	"bytes"
	"log"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The VM gets the connections without their secrets, and the secret of one
// only when it is about to join its network (ARCHITECTURE.md 11.6.3): a
// compromised VM learns the secrets of the networks it claims to see, not
// those of every network saved.

// A secret not yet given to this start of the VM takes a token: secretBurst
// at most, one more every secretEvery.
const (
	secretBurst = 4
	secretEvery = 15 * time.Second
)

// secretBudget bounds the secrets the VM gets. A secret already given since
// the VM started, under the same mark, is given again freely: NetworkManager
// asks again at each join. The tokens outlive a restart of the VM, which
// could otherwise ask for more by restarting.
type secretBudget struct {
	tokens float64
	at     time.Time
	// given are the marks of the secrets given since the VM started, by
	// connection.
	given map[string][]byte
	// told is when a refusal was last written to the journal: one every
	// secretEvery at most, whatever the VM asks.
	told time.Time
}

// started forgets the secrets given: the VM started again without them.
func (b *secretBudget) started() { b.given = nil }

// take tells whether the secret of connection id, of mark mark, may be given
// at now, and notes it given; fresh, not given since the VM started.
func (b *secretBudget) take(id string, mark []byte, now time.Time) (allowed, fresh bool) {
	if g, ok := b.given[id]; ok && bytes.Equal(g, mark) {
		return true, false
	}
	if b.at.IsZero() {
		b.tokens = secretBurst
	} else if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(secretBurst, b.tokens+elapsed.Seconds()/secretEvery.Seconds())
	}
	b.at = now
	if b.tokens < 1 {
		return false, true
	}
	b.tokens--
	if b.given == nil {
		b.given = map[string][]byte{}
	}
	b.given[id] = mark
	return true, true
}

// refuse writes why the secret of connection id is refused, as often as
// the budget lets.
func (m *Manager) refuse(id, why string, now time.Time) {
	m.mu.Lock()
	tell := m.secrets.told.IsZero() || now.Sub(m.secrets.told) >= secretEvery
	if tell {
		m.secrets.told = now
	}
	m.mu.Unlock()
	if tell {
		log.Printf("netvm: secret of %s refused: %s", id, why)
	}
}

// secret answers the VM asking for the secret of a connection: given only
// for a network saved for the person open, as the rules let the VM join it,
// with a secret, that the VM says in range, hidden or being joined, and
// within the budget; refused otherwise.
func (m *Manager) secret(req *netvmv1.SecretRequest, now time.Time) *netvmv1.Secret {
	if req.Ethernet != "" {
		return m.wiredSecret(req, now)
	}
	refused := &netvmv1.Secret{Request: req.Id, Refused: true}
	r := m.rules()
	m.mu.Lock()
	m.load()
	var n *netvmv1.Connection
	for _, c := range m.config.Connections {
		if c.Id == req.Connection {
			n = proto.Clone(c).(*netvmv1.Connection)
			break
		}
	}
	seen := n != nil && (n.Hidden || m.inRange[string(n.Ssid)] || m.joining[n.Id])
	m.mu.Unlock()
	if n == nil || r.ForbidWiFi {
		m.refuse(req.Connection, "not saved", now)
		return refused
	}
	list := givenConnections([]*netvmv1.Connection{n}, r)
	if len(list) == 0 || n.Security == netvmv1.Security_SECURITY_OPEN || byCertificate(n.Enterprise) {
		m.refuse(n.Id, "not given", now)
		return refused
	}
	if authorityInForce(n.Enterprise, now) != nil {
		m.refuse(n.Id, "authority of the server not in force", now)
		return refused
	}
	if !seen {
		m.refuse(n.Id, "not in range", now)
		return refused
	}
	mark := m.mark(n)
	m.mu.Lock()
	allowed, fresh := m.secrets.take(n.Id, mark, now)
	m.mu.Unlock()
	if !allowed {
		m.refuse(n.Id, "too many asked", now)
		return refused
	}
	if fresh {
		log.Printf("netvm: secret of %s given", n.Id)
	}
	return &netvmv1.Secret{Request: req.Id, Mark: mark, Password: n.Password, AccountPassword: n.GetEnterprise().GetPassword()}
}

// authorityInForce tells why the private authority of the server of e does
// not hold at now: the password then goes nowhere. Nil without one.
func authorityInForce(e *netvmv1.Enterprise, now time.Time) error {
	if len(e.GetAuthority()) == 0 {
		return nil
	}
	return policy.AuthorityInForce(e.Authority, now)
}

// wiredSecretID names the account of the card mac in the budget and its
// mark: never the identifier of a connection, which is no MAC address.
func wiredSecretID(mac string) string { return "ethernet " + mac }

// cardOff tells whether the card mac is turned off by the person or kept off
// by the rules r. The caller holds m.mu.
func (m *Manager) cardOff(mac string, r Rules) bool {
	return slices.Contains(m.config.EthernetDisabled, mac) || slices.Contains(m.offCards(r), mac) ||
		(r.ForbidRelayed || r.ForbidCable) && slices.ContainsFunc(m.Config.Relayed, func(c Relay) bool { return c.MAC == mac })
}

// wiredSecret answers the VM asking for the password of the account of an
// Ethernet card (Wired.enterprise), as secret: given only for an account
// the rules let the VM use, on a card not turned off that the VM says a
// cable is in, and within the same budget; refused otherwise.
func (m *Manager) wiredSecret(req *netvmv1.SecretRequest, now time.Time) *netvmv1.Secret {
	refused := &netvmv1.Secret{Request: req.Id, Refused: true}
	mac := req.Ethernet
	id := wiredSecretID(mac)
	r := m.rules()
	m.mu.Lock()
	m.load()
	var w *netvmv1.Wired
	for _, x := range m.config.Wired {
		if x.Mac == mac {
			w = proto.Clone(x).(*netvmv1.Wired)
			break
		}
	}
	// As given (given): the account the rules of the policy let, the card
	// neither turned off by the person nor kept off by the rules.
	off := m.cardOff(mac, r)
	plugged := m.plugged[mac]
	m.mu.Unlock()
	if w == nil || w.Enterprise == nil || off || r.ForbidCable {
		m.refuse(id, "not given", now)
		return refused
	}
	if a := r.Cable; a != nil && invalidLogin(w.Enterprise, a.Method, a.Domain, a.Authority, a.Imposed) {
		m.refuse(id, "not given", now)
		return refused
	}
	if authorityInForce(w.Enterprise, now) != nil {
		m.refuse(id, "authority of the server not in force", now)
		return refused
	}
	if !plugged {
		m.refuse(id, "no cable", now)
		return refused
	}
	mark := m.markWired(w)
	m.mu.Lock()
	allowed, fresh := m.secrets.take(id, mark, now)
	m.mu.Unlock()
	if !allowed {
		m.refuse(id, "too many asked", now)
		return refused
	}
	if fresh {
		log.Printf("netvm: secret of %s given", id)
	}
	return &netvmv1.Secret{Request: req.Id, Mark: mark, AccountPassword: w.Enterprise.Password}
}
