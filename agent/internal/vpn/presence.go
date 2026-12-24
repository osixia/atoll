package vpn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/probesign"
)

// The presence of the computer on the network of an organisation
// (ARCHITECTURE.md 9.2) is proved by the page of a connection, asked by
// osixia-atoll-agent itself outside any tunnel, at a private address, without any
// name in clear. After a change of network, it is tried at once, then
// after retryPresence twice, then no more until the next change; once
// proved, again every recheckPresence. A try lasts presenceTime at most.
const (
	recheckPresence = time.Minute
	retryPresence   = 20 * time.Second
	presenceTries   = 3
	presenceTime    = 5 * time.Second
)

// proof is what proves the presence for a connection: its page, at a
// private address and port, and the key of its server or of its
// signatures.
type proof struct {
	// url is the page, address the private address and port it is asked
	// at, host the host its request says.
	url, address, host string
	https              bool
	// pin is the SHA-256 of the public key of the certificate, signer the
	// key of the signatures: one of them.
	pin    []byte
	signer ed25519.PublicKey
	// name is the name of the server of a page given by name, and resolver
	// the private DNS of the connection that resolves it, address and port,
	// asked directly at the office only (follow).
	name, resolver string
}

// proofOf is the proof of v, if its page can prove the presence.
func proofOf(v *agentv1.Vpn) (proof, bool) {
	if v.Reach == agentv1.Reach_REACH_UNSPECIFIED || v.ProbeUrl == "" {
		return proof{}, false
	}
	u, err := url.Parse(v.ProbeUrl)
	if err != nil {
		return proof{}, false
	}
	p := proof{url: v.ProbeUrl, https: u.Scheme == "https"}
	address, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		p.name = strings.ToLower(u.Hostname())
		if len(v.Dns) > 0 {
			if dns, err := netip.ParseAddr(v.Dns[0]); err == nil && fwvm.Internal(netip.PrefixFrom(dns, 32)) {
				p.resolver = net.JoinHostPort(dns.String(), "53")
			}
		}
		// A name: its address learned through the tunnel, never asked to
		// the network the computer is on.
		if address, err = netip.ParseAddr(v.ProbeAddress); err != nil {
			return proof{}, false
		}
	}
	if !fwvm.Private(netip.PrefixFrom(address, 32)) {
		return proof{}, false
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if p.https {
			port = "443"
		}
	}
	p.address = net.JoinHostPort(address.String(), port)
	// With a key of its certificate, verified before anything is sent, the
	// request says the name, which only that server reads.
	p.host = strings.ToLower(u.Host)
	switch {
	case v.ProbeSigner != "":
		if p.signer, err = probesign.ParseKey(v.ProbeSigner); err != nil {
			return proof{}, false
		}
		// Signed, the server is not known before its answer: the request
		// says nothing of the organisation, neither its name nor the path of
		// its page, the root of the address only, in clear or not.
		scheme := "http"
		if p.https {
			scheme = "https"
		}
		p.url, p.host = scheme+"://"+p.address+"/", p.address
	case p.https && v.ProbeFingerprint != "":
		p.pin, _ = hex.DecodeString(v.ProbeFingerprint)
	case p.https && v.ProbeKey != "" && v.Reach == agentv1.Reach_REACH_OFFICE_DIRECT:
		p.pin, _ = hex.DecodeString(v.ProbeKey)
	}
	if p.signer == nil && len(p.pin) != sha256.Size {
		return proof{}, false
	}
	return p, true
}

func (p proof) equal(o proof) bool {
	return p.url == o.url && p.address == o.address && p.host == o.host && bytes.Equal(p.pin, o.pin) && bytes.Equal(p.signer, o.signer) && p.resolver == o.resolver
}

// at is p asked at address, an IPv4 address.
func (p proof) at(address string) proof {
	_, port, _ := net.SplitHostPort(p.address)
	p.address = net.JoinHostPort(address, port)
	if p.signer != nil {
		scheme, _, _ := strings.Cut(p.url, "://")
		p.url, p.host = scheme+"://"+p.address+"/", p.address
	}
	return p
}

// presence follows the presence of the computer for each connection that
// may use it. Its checks run outside the lock of the service; a result
// counts only for the network it was tried on.
type presence struct {
	mu sync.Mutex
	// network counts the changes of network: a check started on another
	// one does not count.
	network uint64
	// withdrawals counts the changes of network and the presences lost: a
	// plan made before one of them no longer counts (fwvm.ErrWithdrawn).
	withdrawals uint64
	states      map[string]*presenceState
	// wake asks the service for a refresh, when a presence changes; lost is
	// told first, when one is lost, the number of those that still count.
	wake func()
	lost func(number uint64)
	// check tries a proof; checkPresence by default. resolve asks the
	// address of the server of a page to its DNS; resolveDirect by default.
	check   func(context.Context, proof) bool
	resolve func(context.Context, proof) (string, error)
}

type presenceState struct {
	proof    proof
	verified bool
	checking bool
	tries    int
	at       time.Time
	// proved is the start of the latest check that proved the presence.
	proved time.Time
	// learned is the address found for the page at the office, which the
	// connection keeps (learned).
	learned string
}

// moved forgets every presence: the computer is on another network. It
// gives the number of those that count from now on.
func (p *presence) moved() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.network++
	p.withdrawals++
	for _, s := range p.states {
		s.verified, s.tries, s.at = false, 0, time.Time{}
	}
	return p.withdrawals + 1
}

// proven is what is proved at one time, by connection: until when its proof
// counts without another, and the DNS of those whose page has a name, which
// the computer asks directly there. number tells it from what was proved
// before a withdrawal.
type proven struct {
	number    uint64
	until     map[string]time.Time
	resolvers map[string]string
}

func (p *presence) proven() proven {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := proven{number: p.withdrawals + 1, until: map[string]time.Time{}, resolvers: map[string]string{}}
	for id, s := range p.states {
		if !s.verified {
			continue
		}
		out.until[id] = s.proved.Add(fwvm.PresenceTime)
		if s.proof.name != "" && s.proof.resolver != "" {
			out.resolvers[id] = s.proof.resolver
		}
	}
	return out
}

// any tells whether the presence is proved for a connection.
func (p *presence) any() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.states {
		if s.verified {
			return true
		}
	}
	return false
}

// verified tells whether the presence is proved for the connection id.
func (p *presence) verified(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.states[id]
	return s != nil && s.verified
}

// follow keeps the proofs, by connection, and starts the checks due; online,
// the computer has a network to try them on; wake, if set, is told when a
// presence changes, and lost, when one is lost.
func (p *presence) follow(proofs map[string]proof, online bool, wake func(), lost func(uint64)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if wake != nil {
		p.wake = wake
	}
	if lost != nil {
		p.lost = lost
	}
	if p.states == nil {
		p.states = map[string]*presenceState{}
	}
	for id, s := range p.states {
		pr, ok := proofs[id]
		// The address found at the office, kept by the connection: the same
		// presence.
		if ok && s.learned != "" && pr.equal(s.proof.at(s.learned)) {
			s.proof = pr
			continue
		}
		if !ok || !pr.equal(s.proof) {
			delete(p.states, id)
		}
	}
	for id, pr := range proofs {
		s := p.states[id]
		if s == nil {
			s = &presenceState{proof: pr}
			p.states[id] = s
		}
		due := s.verified && time.Since(s.at) >= recheckPresence ||
			!s.verified && s.tries < presenceTries && (s.tries == 0 || time.Since(s.at) >= retryPresence)
		if !online || s.checking || !due {
			continue
		}
		s.checking, s.at = true, time.Now()
		if !s.verified {
			s.tries++
		}
		go p.run(id, s, pr, p.network, s.verified, s.at)
	}
}

// run checks the presence by pr, on the network network. Proved there
// already, the page given by name is asked again to the DNS of its
// connection, directly: a server moved is followed without the tunnel; the
// name is never asked elsewhere (ARCHITECTURE.md 9.2).
func (p *presence) run(id string, s *presenceState, pr proof, network uint64, proved bool, began time.Time) {
	check, resolve := p.check, p.resolve
	if check == nil {
		check = checkPresence
	}
	if resolve == nil {
		resolve = resolveDirect
	}
	ctx, cancel := context.WithTimeout(context.Background(), presenceTime)
	defer cancel()
	learned := ""
	if proved && pr.name != "" && pr.resolver != "" && p.current(network) {
		if address, err := resolve(ctx, pr); err == nil && pr.at(address).address != pr.address {
			learned = address
		}
	}
	ok := false
	if learned != "" {
		if ok = check(ctx, pr.at(learned)); !ok {
			learned = ""
		}
	}
	if !ok {
		ok = check(ctx, pr)
	}
	p.mu.Lock()
	s.checking = false
	changed, withdrawn := false, uint64(0)
	if p.states[id] == s && p.network == network && ok {
		s.proved = began
		if learned != "" {
			s.learned, changed = learned, true
		}
	}
	if p.states[id] == s && p.network == network && s.verified != ok {
		s.verified, changed = ok, true
		if !ok {
			// Lost: tried again as after a change of network.
			s.tries = 1
			p.withdrawals++
			withdrawn = p.withdrawals + 1
		}
	}
	wake, lost := p.wake, p.lost
	p.mu.Unlock()
	if withdrawn != 0 && lost != nil {
		lost(withdrawn)
	}
	if changed && wake != nil {
		wake()
	}
}

// current tells whether network is still the network of the computer.
func (p *presence) current(network uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.network == network
}

// learned is the address found at the office for the page of the
// connection id, empty without one.
func (p *presence) learned(id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s := p.states[id]; s != nil {
		return s.learned
	}
	return ""
}

// resolveDirect asks the address of the server of the page of pr to the DNS
// of its connection, directly by the network: a private IPv4 address.
func resolveDirect(ctx context.Context, pr proof) (string, error) {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp4", pr.resolver)
	}}
	addresses, err := resolver.LookupNetIP(ctx, "ip4", pr.name)
	if err != nil {
		return "", err
	}
	for _, a := range addresses {
		if a = a.Unmap(); a.Is4() && fwvm.Private(netip.PrefixFrom(a, 32)) {
			return a.String(), nil
		}
	}
	return "", errors.New("no private address")
}

// probeAddresses are the addresses and ports of the pages of presence, which
// the computer reaches outside its tunnels.
func (l *Linux) probeAddresses(vpns []*agentv1.Vpn) map[string]bool {
	out := map[string]bool{}
	for _, pr := range l.proofs(vpns) {
		out[pr.address] = true
	}
	return out
}

// checkPresence asks the page of pr at its private address, outside any
// tunnel: in TLS without the name of the server, its key as expected, or
// with a fresh challenge whose answer the key of the organisation signs.
func checkPresence(ctx context.Context, pr proof) bool {
	var dialer net.Dialer
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", pr.address)
	}
	transport := &http.Transport{Proxy: nil, DialContext: dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10}
	if pr.https {
		transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			// No server name: nothing of the organisation in clear.
			c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
				VerifyConnection: func(s tls.ConnectionState) error {
					if pr.pin == nil {
						return nil
					}
					if len(s.PeerCertificates) == 0 {
						return errors.New("no certificate")
					}
					sum := sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)
					if !bytes.Equal(sum[:], pr.pin) {
						return errors.New("another key")
					}
					return nil
				}})
			if err := c.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			return c, nil
		}
	}
	address := pr.url
	var challenge []byte
	if pr.signer != nil {
		challenge = make([]byte, probesign.ChallengeSize)
		if _, err := rand.Read(challenge); err != nil {
			return false
		}
		var err error
		if address, err = probesign.WithChallenge(pr.url, challenge); err != nil {
			return false
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return false
	}
	request.Host = pr.host
	// Nothing of the software either.
	request.Header.Set("User-Agent", "")
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if pr.signer == nil {
		// The key of the server, checked in TLS, is the proof.
		return true
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, probesign.MaxAnswer+1))
	return err == nil && response.StatusCode == http.StatusOK && probesign.Verify(pr.signer, pr.host, challenge, answer)
}

// PresenceChoice tells whether a connection may work directly at the
// office: only with the network VM, which tells the changes of network,
// and the computer behind the firewall VM, which reaches the pages of
// presence (ARCHITECTURE.md 9.2).
func (l *Linux) PresenceChoice() bool {
	return l.NetworkVM && l.Firewall != nil && l.VM != nil
}

// proofs are the proofs of the connections in use that may work at the
// office, by identifier.
func (l *Linux) proofs(vpns []*agentv1.Vpn) map[string]proof {
	proofs := map[string]proof{}
	if !l.PresenceChoice() {
		return proofs
	}
	for _, v := range vpns {
		if !v.Enabled && !Required(v, "") {
			continue
		}
		if p, ok := proofOf(v); ok {
			proofs[v.Id] = p
		}
	}
	return proofs
}

// followPresence keeps the presence of the connections of vpns, tried only
// while the computer has a network.
func (l *Linux) followPresence(vpns []*agentv1.Vpn) {
	// A page found at another address at the office: the connection keeps
	// it, and the service saves it.
	for _, v := range vpns {
		if a := l.presence.learned(v.Id); a != "" && a != v.ProbeAddress {
			log.Printf("network: connection %s: address of the server of its page changed, at the office", v.Id)
			v.ProbeAddress = a
		}
	}
	online := l.UplinkAddress != nil && l.UplinkAddress() != ""
	l.presence.follow(l.proofs(vpns), online, l.Wake, l.withdraw)
}

// Moved tells that the computer is on another network: no presence counts
// until proved again, and what rested on one is cut at once, whatever the
// service waits for (ARCHITECTURE.md 9.2). It needs no lock.
func (l *Linux) Moved() { l.withdraw(l.presence.moved()) }

// withdraw cuts what rests on the presences before number. Not cut, the
// next plan, which no longer rests on them, cuts it or closes everything.
func (l *Linux) withdraw(number uint64) {
	if l.Firewall == nil {
		return
	}
	if err := l.Firewall.Withdraw(number); err != nil {
		log.Printf("network: direct access not cut: %v", err)
	}
}

// applyPlan has the firewall VM apply the plan of vpns. A presence withdrawn
// while it was made or applied, it is made again without it: not a failure,
// the direct access is cut already.
func (l *Linux) applyPlan(ctx context.Context, vpns []*agentv1.Vpn) error {
	for {
		err := l.Firewall.Apply(ctx, l.Plan(vpns))
		if !errors.Is(err, fwvm.ErrWithdrawn) || errors.Is(err, fwvm.ErrIsolation) || ctx.Err() != nil {
			return err
		}
	}
}

// AtOffice tells whether a connection proves the presence of the computer
// on the network of its organisation now (ARCHITECTURE.md 9.2).
func (l *Linux) AtOffice() bool { return l.presence.any() }

// directLink is the state of v when it has no tunnel: "internal" while the
// computer is proved on its network, "away" for a connection for the
// office only elsewhere; empty when it goes by its tunnel.
func (l *Linux) directLink(v *agentv1.Vpn) string {
	present := l.presence.verified(v.Id)
	switch {
	case v.Reach == agentv1.Reach_REACH_OFFICE_ONLY && present:
		return "internal"
	case v.Reach == agentv1.Reach_REACH_OFFICE_ONLY:
		return "away"
	case v.Reach == agentv1.Reach_REACH_OFFICE_DIRECT && present:
		return "internal"
	}
	return ""
}

// Up tells whether the destinations of v are reachable: by its tunnel up,
// or directly, the computer proved on its network.
func Up(v *agentv1.Vpn) bool { return v.Link == "on" || v.Link == "internal" }
