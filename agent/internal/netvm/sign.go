package netvm

import (
	"crypto/sha256"
	"log"
	"net"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// The sign-in by the certificate of the computer (EAP-TLS, ARCHITECTURE.md
// 9.5, « Certificat de l’ordinateur »): the policy alone gives such a
// network, a Wi-Fi or the cable; the VM gets the certificate, public, and
// asks osixia-atoll-agent for each signature of the TLS handshake
// (SignRequest), the key never leaving its TPM. The VM is not trusted: it
// gets signatures only while it joins or uses such a network, a few at a
// time, each a SHA-256 digest. Known limit: what the digest is of cannot be
// told, so that a compromised VM signs in to that network while it may, or
// has another device do so through it.

// ClientCertificate is the certificate of the computer for the enterprise
// networks and its key (netcert.Computer).
type ClientCertificate interface {
	// Certificate is the one in force, in DER, and the name it gives the
	// network; nil while none is.
	Certificate() (der []byte, identity string)
	// Sign signs a SHA-256 digest, in DER.
	Sign(digest []byte) ([]byte, error)
}

// A signature takes a token: signBurst at most, one more every signEvery. A
// sign-in takes one, and so does each access point of a Wi-Fi while moving.
const (
	signBurst = 8
	signEvery = 10 * time.Second
	// maxSigning bounds the signatures the TPM is asked at once: a Wi-Fi and
	// a cable.
	maxSigning = 2
	// signToldEvery spaces what the journal says of the signatures of one
	// network.
	signToldEvery = time.Hour
	// maxSignature bounds a signature ECDSA P-256 in DER.
	maxSignature = 72
)

// signBudget bounds the signatures the VM gets; it outlives its restarts.
type signBudget struct {
	tokens float64
	at     time.Time
	// under way; told, when the journal last said those of a network, and
	// how many since.
	signing int
	told    map[string]*signTold
}

type signTold struct {
	at    time.Time
	count int
}

// take takes a token and a place at now, given back by done.
func (b *signBudget) take(now time.Time) bool {
	if b.at.IsZero() {
		b.tokens = signBurst
	} else if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(signBurst, b.tokens+elapsed.Seconds()/signEvery.Seconds())
	}
	b.at = now
	if b.tokens < 1 || b.signing >= maxSigning {
		return false
	}
	b.tokens--
	b.signing++
	return true
}

// tell counts a signature for id and tells how many to write, 0 for none.
func (b *signBudget) tell(id string, now time.Time) int {
	if b.told == nil {
		b.told = map[string]*signTold{}
	}
	t := b.told[id]
	if t == nil {
		if len(b.told) >= MaxConnections {
			clear(b.told)
		}
		t = &signTold{}
		b.told[id] = t
	}
	t.count++
	if !t.at.IsZero() && now.Sub(t.at) < signToldEvery {
		return 0
	}
	n := t.count
	t.at, t.count = now, 0
	return n
}

// byCertificate tells whether e signs in by the certificate of the computer.
func byCertificate(e *netvmv1.Enterprise) bool {
	return e.GetMethod() == netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS
}

// clientCertificate is the certificate to sign in with now, nil without.
func (m *Manager) clientCertificate() (der []byte, identity string) {
	if m.Client == nil {
		return nil, ""
	}
	return m.Client.Certificate()
}

// asksCertificate tells whether the rules have a network signed in to by the
// certificate of the computer.
func (r Rules) asksCertificate() bool {
	return r.cableCertificate() || slices.ContainsFunc(r.OrgWiFis, OrgWiFi.certificate)
}

// cableCertificate tells whether the cables sign in by it.
func (r Rules) cableCertificate() bool {
	return r.Cable != nil && r.Cable.Method == netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS
}

// withCertificate completes c, as the VM will receive it, with the
// certificate of the computer: in the connections joined by it, dropped
// while there is none, and in the settings of the cards whose network asked
// them to sign in, when the policy says so. The account the person gave a
// card comes first. It takes m.mu.
func (m *Manager) withCertificate(c *netvmv1.Config, r Rules) {
	var der []byte
	identity := ""
	if r.asksCertificate() {
		der, identity = m.clientCertificate()
	}
	c.Connections = slices.DeleteFunc(c.Connections, func(n *netvmv1.Connection) bool {
		if !byCertificate(n.Enterprise) {
			return false
		}
		n.Enterprise.Certificate, n.Enterprise.Identity = der, identity
		return der == nil
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	m.givenCertificate, m.givenAsked = der, nil
	if der == nil || !r.cableCertificate() || r.ForbidCable {
		return
	}
	m.givenAsked = m.askedCards()
	for _, mac := range m.givenAsked {
		i := slices.IndexFunc(c.Wired, func(w *netvmv1.Wired) bool { return w.Mac == mac })
		if i < 0 {
			if len(c.Wired) >= maxEthernet {
				continue
			}
			i = len(c.Wired)
			c.Wired = append(c.Wired, &netvmv1.Wired{Mac: mac})
		}
		if c.Wired[i].Enterprise == nil {
			c.Wired[i].Enterprise = &netvmv1.Enterprise{Method: r.Cable.Method, Domain: r.Cable.Domain, Authority: r.Cable.Authority, Certificate: der, Identity: identity}
		}
	}
}

// followAsked keeps the cards whose network asked them to sign in, until
// their cable is unplugged: a switch asks no more once answered. What the VM
// says only chooses when the certificate is given to a card. The caller holds
// m.mu.
func (m *Manager) followAsked(s *netvmv1.Status) {
	asked := map[string]bool{}
	for _, e := range s.Ethernet {
		if e.Carrier && (e.Eapol || m.asked[e.Mac]) {
			asked[e.Mac] = true
		}
	}
	m.asked = asked
}

// askedCards are those cards, in order. The caller holds m.mu.
func (m *Manager) askedCards() []string {
	var macs []string
	for mac := range m.asked {
		macs = append(macs, mac)
	}
	slices.Sort(macs)
	return macs
}

// keepCertificate gives the VM its configuration again when the certificate
// of the computer is no longer the one it has, installed, replaced, removed,
// expired or in force since, or when a card has to sign in by it, or no
// longer: checked at each state of the VM, every two seconds at most.
func (m *Manager) keepCertificate() {
	r := m.rules()
	var der []byte
	asks := r.asksCertificate()
	if asks {
		der, _ = m.clientCertificate()
	}
	m.mu.Lock()
	if !asks && m.givenCertificate == nil {
		m.mu.Unlock()
		return
	}
	var asked []string
	if der != nil && r.cableCertificate() && !r.ForbidCable {
		asked = m.askedCards()
	}
	var c *netvmv1.Config
	port := m.port
	if (string(der) != string(m.givenCertificate) || !slices.Equal(asked, m.givenAsked)) && port != nil && m.config != nil {
		m.config = proto.Clone(m.config).(*netvmv1.Config)
		m.config.Generation++
		c = m.config
	}
	m.mu.Unlock()
	if c == nil {
		return
	}
	if err := m.send(port, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Config{Config: m.sent(c)}}); err != nil {
		log.Printf("netvm: certificate of the computer: %v", err)
	}
}

// signature answers the VM asking for a signature: a refusal at once, with
// the reading of its messages, so that a VM asking without reading the
// answers only holds itself up; the signature after the TPM, off that
// reading, maxSigning at most.
func (m *Manager) signature(conn net.Conn, req *netvmv1.SignRequest) error {
	id, allowed := m.admitSign(req, time.Now())
	if !allowed {
		return m.send(conn, signatureMessage(&netvmv1.Signature{Request: req.Id, Refused: true}))
	}
	go func() {
		if err := m.send(conn, signatureMessage(m.sign(req, id, time.Now))); err != nil {
			log.Printf("netvm: signature: %v", err)
		}
	}()
	return nil
}

func signatureMessage(s *netvmv1.Signature) *netvmv1.HostMessage {
	return &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Signature{Signature: s}}
}

// admitSign tells whether the VM may have the signature req asks for: for a
// network the policy joins by the certificate of the computer, being joined
// or in use, within the budget, a place of which it takes. id names the
// network in the journal.
func (m *Manager) admitSign(req *netvmv1.SignRequest, now time.Time) (id string, allowed bool) {
	id = req.Connection
	if req.Ethernet != "" {
		id = "ethernet " + req.Ethernet
	}
	why := ""
	// Checked again here: no other digest reaches the key.
	if len(req.Digest) != sha256.Size {
		why = "not a SHA-256 digest"
	} else {
		why = m.maySign(req, now)
	}
	if why == "" {
		m.mu.Lock()
		if !m.signs.take(now) {
			why = "too many asked"
		}
		m.mu.Unlock()
	}
	if why != "" {
		m.refuseSign(id, why, now)
	}
	return id, why == ""
}

// sign has the TPM sign the digest of req, admitted, and gives its place
// back; refused when that stopped being allowed while the TPM worked.
func (m *Manager) sign(req *netvmv1.SignRequest, id string, now func() time.Time) *netvmv1.Signature {
	signature, err := m.Client.Sign(req.Digest)
	m.mu.Lock()
	m.signs.signing--
	m.mu.Unlock()
	why := ""
	if err != nil {
		why = err.Error()
	} else {
		why = m.maySign(req, now())
	}
	if why != "" {
		m.refuseSign(id, why, now())
		return &netvmv1.Signature{Request: req.Id, Refused: true}
	}
	m.mu.Lock()
	n := m.signs.tell(id, now())
	m.mu.Unlock()
	if n > 0 {
		log.Printf("netvm: %d signature(s) of the computer given for %s", n, id)
	}
	return &netvmv1.Signature{Request: req.Id, Signature: signature}
}

// maySign tells why the VM may not have a signature for the network of req
// at now, empty when it may.
func (m *Manager) maySign(req *netvmv1.SignRequest, now time.Time) string {
	r := m.rules()
	if der, _ := m.clientCertificate(); !r.asksCertificate() || der == nil {
		return "no certificate to sign in with"
	}
	if req.Ethernet != "" {
		return m.mayCableSign(req.Ethernet, r, now)
	}
	m.mu.Lock()
	m.load()
	var n *netvmv1.Connection
	for _, c := range m.config.Connections {
		if c.Id == req.Connection {
			n = proto.Clone(c).(*netvmv1.Connection)
			break
		}
	}
	on := m.config.WifiEnabled
	joining := n != nil && (m.joining[n.Id] || m.activeID == n.Id)
	m.mu.Unlock()
	switch {
	case n == nil || !byCertificate(n.Enterprise):
		return "not a network joined by certificate"
	case !on || r.ForbidWiFi || len(givenConnections([]*netvmv1.Connection{n}, r)) == 0:
		return "not given"
	case authorityInForce(n.Enterprise, now) != nil:
		return "authority of the server not in force"
	case !joining:
		return "not being joined"
	}
	return ""
}

// mayCableSign is maySign for the Ethernet card mac.
func (m *Manager) mayCableSign(mac string, r Rules, now time.Time) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	w := m.wired(mac)
	switch {
	case !r.cableCertificate() || w != nil && w.Enterprise != nil:
		return "not a cable joined by certificate"
	case r.ForbidCable || m.cardOff(mac, r):
		return "not given"
	case authorityInForce(&netvmv1.Enterprise{Authority: r.Cable.Authority}, now) != nil:
		return "authority of the server not in force"
	case !m.plugged[mac] || !m.asked[mac]:
		return "its network asks for nothing"
	}
	return ""
}

// refuseSign writes why a signature for id is refused, once every secretEvery
// at most, whatever the VM asks.
func (m *Manager) refuseSign(id, why string, now time.Time) {
	m.mu.Lock()
	tell := m.signRefused.IsZero() || now.Sub(m.signRefused) >= secretEvery
	if tell {
		m.signRefused = now
	}
	m.mu.Unlock()
	if tell {
		log.Printf("netvm: signature for %s refused: %s", id, why)
	}
}
