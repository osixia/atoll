package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/probesign"
	"google.golang.org/protobuf/proto"
)

func Tap(index int) string     { return gate.Tap(index) }
func Gateway(index int) string { return gate.Gateway(index) }
func Guest(index int) string   { return gate.Guest(index) }

type Run func(context.Context, string, string, ...string) (string, error)

// Linux carries the private networks in the VPN VM and the filtering of the
// environments in the firewall VM, both always (ARCHITECTURE.md 11.6.5): the
// host never carries a tunnel nor reads the frames of an environment. It owns
// only at-env*, the links of the two VMs and nft's osixia-atoll table, and
// never changes the host default route, resolvers or existing firewall
// without the network VM.
type Linux struct {
	UID          uint32
	Environments []string
	Run          Run
	// Generation reads the generation of nf_tables (NFTGeneration): the
	// rules of a refresh, the same as the last written, are not written again
	// while it has not changed since (nftKept). Nil, they are written at each
	// refresh.
	Generation func() (uint32, error)
	// written is the ruleset last written alone, at the generation
	// writtenAt; empty when unknown.
	writtenMu sync.Mutex
	written   string
	writtenAt uint32
	// VM carries the tunnels in the VPN system VM (ARCHITECTURE.md 11.6.3):
	// its clear side faces the firewall VM, its encrypted side reaches the
	// servers of the tunnels only.
	VM VMTunnels
	// Resolve replaces the isolated resolver in tests.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Firewall applies the plan of the firewall in the firewall VM
	// (ARCHITECTURE.md 11.6.3): the host has no address on the links of the
	// environments, nor reads their frames, and only routes the uplink of
	// the firewall VM.
	Firewall Firewall
	// NetworkVM tells that the cards are the network VM's
	// (ARCHITECTURE.md 11.6.3): the uplink of the firewall VM is joined to
	// it, the host routes nothing, and the computer itself goes out behind
	// the firewall VM, as the environment HostEnvironment after the others:
	// its tunnels and its mode are chosen as theirs, the names of the
	// servers of the tunnels and its time servers going out directly.
	NetworkVM bool
	// Asleep tells that the firewall VM is stopped on purpose, out of the
	// Osixia Atoll session of an added session (ARCHITECTURE.md 11.6.5): as
	// without its image, the environments have no network and every tunnel
	// is down; the VPN VM is given no tunnel, and stops after its linger.
	Asleep bool
	// ExtraLinks are the links the host may use besides its link to the firewall
	// VM, for development only (uplinkRules).
	ExtraLinks []string
	// UplinkAddress gives the address the network gives the computer, as a
	// prefix; empty while it has none. Nil when nothing tells it: the
	// computer keeps its cards without NetworkManager.
	UplinkAddress func() string
	// Upstream gives the resolvers and the time servers of the network.
	Upstream func() (resolvers, ntp []string)
	// Medium, with NetworkVM, tells how the computer is connected
	// (netvm.Wired, netvm.WiFi, empty while it is not): an environment kept
	// from that way is closed (SetMedia).
	Medium  func() string
	noMedia map[string]map[string]bool
	// Diagnose, with NetworkVM, says what of the network keeps a tunnel
	// from coming up, empty when nothing does (ARCHITECTURE.md 9.3).
	Diagnose func() string
	// Wake asks the service for a refresh, when a presence on the network of
	// an organisation is proved or lost.
	Wake func()
	// TimeServers supplies the current NTS policy only on our ISO.
	TimeServers func() policy.TimeServers
	// clock are the time servers of the computer (clock.go).
	clock clock
	// Portal puts the captive portal VM behind the firewall
	// VM too, on fwvm.PortalTap, kept to the web, never through a tunnel
	// (ARCHITECTURE.md 9.4).
	Portal bool
	// tunnels are the tunnels given to the VM, by identifier.
	tunnels map[string]*vpnvmv1.Tunnel
	// local are the environments that reach the local network.
	local map[string]bool
	// only are the environments that go nowhere outside their tunnels.
	only map[string]bool
	// cut are the environments whose network is cut: closed in the plan.
	cut     map[string]bool
	known   map[string]bool
	lastTry map[string]time.Time
	// since is when a tunnel down began to try, until its handshake; tries,
	// how many times it tried again since, which spaces the next try
	// (retryDelay); unresolved, that the name of its server was not found.
	since      map[string]time.Time
	tries      map[string]int
	unresolved map[string]bool
	// signed are the signed probes of the tunnels up (signedProbe).
	signed map[string]*signed
	// reached is when the page of each tunnel last answered, for the
	// tolerance of probeGrace.
	reached map[string]reached
	// presence is the presence of the computer on the networks of the
	// connections; applied, the state of each connection without tunnel at
	// the latest Apply (directLink).
	presence presence
	applied  map[string]string
	// sources are the slots of the addresses of the tunnels, by connection:
	// the one their DNS is asked from (DNSSource) and the one a tunnel of
	// IKEv2 goes out from (vpnvm.EncryptedSource).
	sources    map[string]int
	prepared   map[string]bool
	configs    []*agentv1.Vpn
	needsApply bool
}

type bounded struct{ bytes.Buffer }

func (b *bounded) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 65536 {
		return 0, errors.New("command output too large")
	}
	return b.Buffer.Write(p)
}

func Command(ctx context.Context, path, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	var out, bad bounded
	cmd.Stdout = &out
	cmd.Stderr = &bad
	err := cmd.Run()
	return out.String(), err // Never return stderr containing secrets.
}

func (l *Linux) run(ctx context.Context, path, input string, args ...string) (string, error) {
	if l.Run != nil {
		return l.Run(ctx, path, input, args...)
	}
	return Command(ctx, path, input, args...)
}
func (l *Linux) ip(ctx context.Context, args ...string) error {
	_, err := l.run(ctx, "/usr/sbin/ip", "", args...)
	return err
}
func (l *Linux) nft(ctx context.Context, text string) error {
	before, known := l.generation()
	l.remember("", 0)
	_, err := l.run(ctx, "/usr/sbin/nft", text, "-f", "-")
	// Written alone, in one transaction: the next generation. Another
	// change in between, from any program, leaves it unknown, written again
	// at the next refresh.
	if after, ok := l.generation(); err == nil && known && ok && after == before+1 {
		l.remember(text, after)
	}
	return err
}

// nftKept writes text, unless it is the ruleset last written and nf_tables
// has not changed since, by any program: rules removed or replaced by
// another one are written again at the next refresh, as before, without
// an nft every refresh when nothing changed.
func (l *Linux) nftKept(ctx context.Context, text string) error {
	l.writtenMu.Lock()
	same, at := l.written != "" && l.written == text, l.writtenAt
	l.writtenMu.Unlock()
	if same {
		if now, ok := l.generation(); ok && now == at {
			return nil
		}
	}
	return l.nft(ctx, text)
}

func (l *Linux) remember(text string, at uint32) {
	l.writtenMu.Lock()
	l.written, l.writtenAt = text, at
	l.writtenMu.Unlock()
}

// generation is that of nf_tables, false when unknown.
func (l *Linux) generation() (uint32, bool) {
	if l.Generation == nil {
		return 0, false
	}
	g, err := l.Generation()
	return g, err == nil
}

// configureVM prepares the tunnel of v for the VPN VM: its server resolved
// by the host, IPv4 only, the VM having no IPv6, and the addresses of the
// environments that use it.
func (l *Linux) configureVM(ctx context.Context, dns *serverDNS, v *agentv1.Vpn, previous *vpnvmv1.Tunnel) error {
	endpoint, err := dns.resolveEndpoint(ctx, v.Endpoint)
	if err != nil {
		return fmt.Errorf("%w: %v", errUnresolved, err)
	}
	t := &vpnvmv1.Tunnel{Id: v.Id, Endpoint: endpoint, Keepalive: v.Keepalive}
	// IPsec/IKEv2 by strongSwan in the VM: no key, the address from the
	// server; the account of the person goes to the VM alone.
	if v.Ikev2 != nil {
		t.Kind = vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2
		// From its own address, so that several tunnels reach one server.
		t.LocalAddress = vpnvm.EncryptedSource(l.slot(v.Id))
		t.Ikev2 = &vpnvmv1.Ikev2{ServerId: v.Ikev2.ServerId, Ca: []byte(v.Ikev2.Ca), Identity: v.Ikev2.Identity, Password: []byte(v.Ikev2.Password)}
		// By this computer: its certificate and its key, to the VM alone.
		if v.Ikev2.Computer {
			t.Ikev2 = &vpnvmv1.Ikev2{ServerId: v.Ikev2.ServerId, Ca: []byte(v.Ikev2.Ca), Certificate: []byte(v.Ikev2.Certificate), PrivateKey: []byte(v.Ikev2.PrivateKey)}
		}
		a := v.Ikev2.Algorithms
		t.Ikev2.IkeAlgorithms, t.Ikev2.EspAlgorithms, t.Ikev2.Signatures = a.GetIke(), a.GetEsp(), a.GetSignatures()
	}
	for _, k := range []struct {
		text string
		key  *[]byte
	}{{v.PrivateKey, &t.PrivateKey}, {v.PeerKey, &t.PeerKey}, {v.PresharedKey, &t.PresharedKey}} {
		if k.text == "" {
			continue
		}
		if *k.key, err = base64.StdEncoding.DecodeString(k.text); err != nil {
			return err
		}
	}
	for _, a := range v.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			t.Addresses = append(t.Addresses, p.String())
		}
	}
	for _, a := range v.AllowedIps {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			t.AllowedIps = append(t.AllowedIps, p.Masked().String())
		}
	}
	for i, env := range l.all() {
		// Only the environments that use it now go through it.
		if env != "" && Active(v, env) {
			t.Sources = append(t.Sources, Guest(i))
		}
	}
	for _, d := range v.Dns {
		if a, err := netip.ParseAddr(d); err == nil && a.Is4() {
			t.Dns = append(t.Dns, a.String())
		}
	}
	t.Probe, t.ProbeText, t.ProbeSigned = v.ProbeUrl, v.ProbeText, v.ProbeSigner != ""
	t.DnsSource = l.DNSSource(v.Id)
	l.tunnels[v.Id] = t
	v.Link = "connecting"
	// A tunnel up with the same keys and server keeps its session in the VM
	// (wg syncconf): it stays up, and an environment that requires it is not
	// closed while the next state of the VM comes.
	if previous != nil && previous.Endpoint == t.Endpoint && previous.LocalAddress == t.LocalAddress && bytes.Equal(previous.PrivateKey, t.PrivateKey) &&
		bytes.Equal(previous.PeerKey, t.PeerKey) && bytes.Equal(previous.PresharedKey, t.PresharedKey) && proto.Equal(previous.Ikev2, t.Ikev2) {
		if h := l.VM.Handshake(v.Id); h > 0 && time.Since(time.Unix(h, 0)) < 3*time.Minute {
			v.Link = "on"
		}
	}
	l.lastTry[v.Id] = time.Now()
	return nil
}

// A numeric server needs no lookup and starts no resolver.
func (dns *serverDNS) resolveEndpoint(ctx context.Context, endpoint string) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return "", errors.New("IPv6 server")
		}
		return a.String() + ":" + port, nil
	}
	addresses, err := dns.lookup(ctx, host)
	if err != nil {
		return "", err
	}
	for _, a := range addresses {
		if a = a.Unmap(); a.Is4() {
			return a.String() + ":" + port, nil
		}
	}
	return "", errors.New("no IPv4 address for the server")
}

// vmConfig is the configuration of the tunnels for the VM, in the order of
// vpns.
func (l *Linux) vmConfig(vpns []*agentv1.Vpn) *vpnvmv1.Config {
	c := &vpnvmv1.Config{}
	for _, v := range vpns {
		if t := l.tunnels[v.Id]; t != nil {
			c.Tunnels = append(c.Tunnels, t)
		}
	}
	return c
}

// Block keeps isolation in place on shutdown and after partial failures.
// missing tells that the image of the VPN VM or of the firewall VM is not
// on this computer: the environments run without network, their links
// leading nowhere and dropped by the host, and every tunnel is down, saying
// why (ARCHITECTURE.md 11.6.5). Never a fallback on the host.
// Asleep, the firewall VM is missing as well.
func (l *Linux) missing() bool { return l.VM == nil || l.Firewall == nil || l.Asleep }

// missingFailure is what a tunnel down for want of these VMs says;
// asleepFailure, for want of the Osixia Atoll session.
const (
	missingFailure = "Les réseaux privés ne sont pas installés sur cet ordinateur."
	asleepFailure  = "Possible seulement dans la session Osixia Atoll."
)

// What the other tunnels down say (audit.go reads them).
const (
	unpreparedFailure      = "La connexion n’a pas pu être préparée."
	computerRefusedFailure = "Le serveur a refusé cet ordinateur : son certificat n’est pas ou plus reconnu, voyez avec l’administrateur."
	refusedFailure         = "Le serveur a refusé la connexion : vérifiez l’identifiant, le mot de passe et le nom du serveur."
	untrustedFailure       = "Ce serveur n’est pas celui attendu : vérifiez son certificat et son nom."
	algorithmsFailure      = "Le serveur n’accepte pas les algorithmes de chiffrement de cette connexion : demandez les bons à la personne qui le gère."
	addressFailure         = "Le serveur a donné à cet ordinateur une adresse qui ne peut pas servir ici : signalez-le à la personne qui le gère."
	unresolvedFailure      = "Le nom du serveur n’a pas été trouvé."
	unansweredFailure      = "Le serveur ne répond pas."
)

// resting tells a connection whose tunnel stays down: turned off everywhere,
// used by no running environment, or waiting for its account or enrolment.
// Its destinations stay closed to the uses still active (Plan).
func resting(v *agentv1.Vpn) bool {
	return !v.Enabled && !Required(v, "") || v.Idle || pending(v)
}

// closedTunnels marks every tunnel wanted down, for want of the VMs.
func (l *Linux) closedTunnels(vpns []*agentv1.Vpn) {
	failure := missingFailure
	if l.VM != nil && l.Firewall != nil {
		failure = asleepFailure
	}
	for _, v := range vpns {
		v.Probe = ""
		if !resting(v) {
			v.Link, v.Failure = "failed", failure
		} else {
			v.Link, v.Failure = "off", ""
		}
	}
}

func (l *Linux) Block(ctx context.Context) error {
	var firewallErr error
	if l.Firewall != nil {
		firewallErr = l.Firewall.Block(ctx)
	}
	if err := l.nft(ctx, l.Rules(nil)); err != nil {
		for i, env := range l.Environments {
			if env != "" {
				_ = l.ip(ctx, "link", "set", "dev", Tap(i), "down")
			}
		}
		return errors.Join(firewallErr, err)
	}
	return firewallErr
}

func (l *Linux) Apply(ctx context.Context, vpns []*agentv1.Vpn) (err error) {
	l.needsApply = true
	defer func() {
		if err == nil {
			return
		}
		l.needsApply = true
		for _, v := range vpns {
			if !resting(v) {
				v.Link = "failed"
				v.Failure = unpreparedFailure
			}
		}
		// The request may have timed out; closing the gate must still run.
		stop, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		err = errors.Join(err, l.Block(stop))
	}()
	// Closing the gate is atomic and precedes every configuration mutation.
	if err := l.nft(ctx, l.Rules(nil)); err != nil {
		return err
	}
	// Confirm closure (or host quarantine while the VM is absent) before
	// releasing the slot of a connection, whose addresses (DNSSource,
	// vpnvm.EncryptedSource) another tunnel may take later while the
	// firewall VM still applies a plan naming it; and at the first Apply,
	// whatever plan the VM kept. This precedes the bootstrap plan that opens
	// only the names needed to prepare tunnels. Otherwise the plans that
	// follow are enough: a tunnel removed, or its DNS or keys changed, under
	// an older plan only refuses, its names finding no rule in the VPN VM,
	// and closing every environment at each Apply would cut them all at each
	// try of a tunnel down (ARCHITECTURE.md 11.6.3). Other time servers too:
	// stopping their service is slow, and nothing that no longer may pass
	// waits for it.
	if !l.missing() && (l.known == nil || l.releases(vpns) || l.otherTimeServers()) {
		if err := l.Firewall.Apply(ctx, &fwvmv1.Plan{Closed: true}); err != nil {
			return err
		}
	}
	// No longer behind the firewall VM, the computer asks the time of its
	// own servers again.
	if l.TimeServers != nil {
		if err := l.selectTimeServers(ctx); err != nil {
			return err
		}
	} else if !l.NetworkVM && l.clock.given != "" {
		forgetTimeServers(ctx, l.run)
		l.clock = clock{fallback: l.clock.fallback}
	}
	if l.known == nil {
		l.known = map[string]bool{}
		l.lastTry = map[string]time.Time{}
		l.since = map[string]time.Time{}
		l.tries = map[string]int{}
		l.unresolved = map[string]bool{}
		l.signed = map[string]*signed{}
		l.applied = map[string]string{}
		l.prepared = map[string]bool{}
	}
	for _, v := range vpns {
		v.Link = "off"
		v.Failure = ""
	}
	if l.Portal {
		if err := l.portalTap(ctx); err != nil {
			return err
		}
	}
	for i, env := range l.Environments {
		if env == "" {
			continue
		}
		tap := Tap(i)
		if err := l.ip(ctx, "link", "show", "dev", tap); err != nil {
			if err := l.ip(ctx, "tuntap", "add", "dev", tap, "mode", "tap", "user", strconv.FormatUint(uint64(l.UID), 10)); err != nil {
				return err
			}
		}
		// Joined to the firewall VM (package fwvm), without address.
		if err := l.ip(ctx, "link", "set", "dev", tap, "up"); err != nil {
			return err
		}
	}
	active := map[string]bool{}
	for _, v := range vpns {
		active[v.Id] = true
	}
	for id := range l.known {
		if !active[id] {
			l.releaseSource(id)
			delete(l.known, id)
		}
	}
	previous := l.tunnels
	l.tunnels = map[string]*vpnvmv1.Tunnel{}
	if l.missing() {
		l.closedTunnels(vpns)
		// No tunnel left in the VPN VM, which has no way out while the
		// firewall VM sleeps.
		if l.Asleep && l.VM != nil {
			if err := l.VM.Configure(ctx, &vpnvmv1.Config{}); err != nil {
				return err
			}
		}
		l.configs = vpns
		l.needsApply = false
		return nil
	}
	// Behind the firewall VM, the computer resolves the servers of the
	// tunnels through it: their names go out directly before the tunnels
	// are prepared, every tunnel still down.
	if l.NetworkVM {
		if err := l.applyPlan(ctx, vpns); err != nil {
			return err
		}
	}
	dns := l.serverDNS()
	defer dns.close()
	for _, v := range vpns {
		l.known[v.Id] = true
		if resting(v) {
			l.forgetTries(v.Id)
			// Its uses may stay active: down at once, so that the plan closes
			// its destinations now rather than at the next refresh.
			v.Link, v.Failure, v.Probe = "off", "", ""
			continue
		}
		// At the office, or for it only: no tunnel (ARCHITECTURE.md 9.2).
		if link := l.directLink(v); link != "" {
			l.forgetTries(v.Id)
			l.prepared[v.Id] = true
			l.applied[v.Id] = link
			v.Link, v.Failure, v.Probe = link, "", ""
			continue
		}
		delete(l.applied, v.Id)
		if _, ok := l.since[v.Id]; !ok {
			l.since[v.Id] = time.Now()
		}
		err := l.configureVM(ctx, dns, v, previous[v.Id])
		l.lastTry[v.Id] = time.Now()
		l.prepared[v.Id] = err == nil
		l.unresolved[v.Id] = errors.Is(err, errUnresolved)
		if err != nil {
			log.Printf("network: connection %s not prepared: %v", v.Id, err)
			v.Link = "failed"
			v.Failure = unpreparedFailure
			if l.unresolved[v.Id] {
				v.Failure = l.failure(v.Id)
			}
			v.Probe = ""
		}
	}
	// The tunnels go to the VPN VM, and the environments are routed as the
	// plan of the firewall says (package gate).
	if err := l.VM.Configure(ctx, l.vmConfig(vpns)); err != nil {
		return err
	}
	if err := l.applyPlan(ctx, vpns); err != nil {
		return err
	}
	l.configs = vpns
	l.needsApply = false
	return l.settle(ctx, vpns, dns)
}

// settle reads the state of the tunnels just applied. A presence at the
// office proved or lost meanwhile is applied next, Wake asking for it: not
// a failure, which would close everything until the next try.
func (l *Linux) settle(ctx context.Context, vpns []*agentv1.Vpn, dns *serverDNS) error {
	if err := l.refresh(ctx, vpns, dns); !errors.Is(err, errNeedsApply) {
		return err
	}
	return nil
}

// learnKey keeps the key of the server of the https probe of v, which
// answered through the tunnel, authenticated by WireGuard: another key there
// is that of a certificate renewed, taken in its place (ARCHITECTURE.md
// 9.1). The service saves it.
func (l *Linux) learnKey(v *agentv1.Vpn) {
	key := l.VM.ProbeKey(v.Id)
	if len(key) == 0 || !strings.HasPrefix(v.ProbeUrl, "https://") {
		return
	}
	if text := hex.EncodeToString(key); text != v.ProbeKey {
		if v.ProbeKey == "" {
			log.Printf("network: connection %s: key of the server of its page learned", v.Id)
		} else {
			log.Printf("network: connection %s: key of the server of its page changed", v.Id)
		}
		v.ProbeKey = text
	}
}

// A signed probe is asked every signedEvery, and its answer must come
// within answerTime of its challenge, as osixia-atoll-agent measures it, whatever
// the VM says.
const (
	signedEvery = 30 * time.Second
	answerTime  = 12 * time.Second
)

// signed is the signed probe of a tunnel up: the challenge waiting for its
// answer, nil for none, when it was sent, and the latest result. asked is
// the probe and its key, a change starting again.
type signed struct {
	asked     string
	challenge []byte
	at        time.Time
	result    string
}

// signedProbe asks the signed probe of v with a fresh challenge, and checks
// its answer itself, the VPN VM only carrying it (ARCHITECTURE.md 9.1,
// expert level): signed by the key of the organisation for this challenge
// and this host, in time. It gives the result to show.
func (l *Linux) signedProbe(ctx context.Context, v *agentv1.Vpn) (string, error) {
	asked := v.ProbeUrl + "\n" + v.ProbeSigner
	s := l.signed[v.Id]
	if s == nil || s.asked != asked {
		s = &signed{asked: asked}
		l.signed[v.Id] = s
	}
	if s.challenge != nil {
		a := l.VM.SignedAnswer(v.Id)
		switch {
		case bytes.Equal(a.Challenge, s.challenge):
			s.result = "unreachable"
			key, err1 := probesign.ParseKey(v.ProbeSigner)
			host, err2 := probesign.Host(v.ProbeUrl)
			if err1 == nil && err2 == nil && a.At.Sub(s.at) <= answerTime && probesign.Verify(key, host, s.challenge, a.Body) {
				s.result = "reachable"
				l.learnAddress(v)
			}
			s.challenge = nil
		case time.Since(s.at) > answerTime:
			s.result = "unreachable"
			s.challenge = nil
		}
	}
	if s.challenge == nil && time.Since(s.at) >= signedEvery {
		challenge := make([]byte, probesign.ChallengeSize)
		if _, err := rand.Read(challenge); err != nil {
			return "", err
		}
		if err := l.VM.Challenge(ctx, v.Id, challenge); err != nil {
			return "", err
		}
		s.challenge, s.at = challenge, time.Now()
	}
	return s.result, nil
}

// learnAddress keeps the address of the server of the page of v, which
// answered through the tunnel, for the presence at the office: private
// only, never asked to the network the computer is on (ARCHITECTURE.md
// 9.2). The service saves it.
func (l *Linux) learnAddress(v *agentv1.Vpn) {
	a, err := netip.ParseAddr(l.VM.ProbeAddress(v.Id))
	if err != nil || !fwvm.Private(netip.PrefixFrom(a, 32)) || a.String() == v.ProbeAddress {
		return
	}
	if v.ProbeAddress != "" {
		log.Printf("network: connection %s: address of the server of its page changed", v.Id)
	}
	v.ProbeAddress = a.String()
}

// errUnresolved is a tunnel whose server name was not found.
var errUnresolved = errors.New("server name not resolved")

// refusal is what the person reads when the server of the tunnel of IKEv2
// v refused it, or does not answer, as the VM tells it; empty otherwise. It
// only explains: the tunnel is down whatever it says.
func (l *Linux) refusal(v *agentv1.Vpn) string {
	if v.Ikev2 == nil {
		return ""
	}
	switch l.VM.Failure(v.Id) {
	case vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED:
		if v.Ikev2.Computer {
			return computerRefusedFailure
		}
		return refusedFailure
	case vpnvmv1.TunnelFailure_TUNNEL_FAILURE_SERVER_UNTRUSTED:
		return untrustedFailure
	case vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS:
		return algorithmsFailure
	case vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ADDRESS:
		return addressFailure
	}
	return ""
}

// retryDelay is how long a tunnel down waits before trying again, after
// tries tries: longer each time, up to a minute (ARCHITECTURE.md 9.3).
func retryDelay(tries int) time.Duration {
	return min(10*time.Second<<min(tries, 3), time.Minute)
}

// Retry forgets the tries of the tunnels down, as when the computer joins
// another network: each tries again at the next refresh, its delay growing
// from the start again, and is connecting again.
func (l *Linux) Retry() {
	if l.TimeServers != nil {
		l.clock.at = time.Time{}
	}
	for id := range l.lastTry {
		l.lastTry[id] = time.Time{}
	}
	clear(l.since)
	clear(l.tries)
}

func (l *Linux) forgetTries(id string) {
	delete(l.since, id)
	delete(l.tries, id)
	delete(l.unresolved, id)
}

// failure says why the tunnel id does not come up, from what the computer
// knows alone, never a test of its own (ARCHITECTURE.md 9.3): the network
// first, then the server.
func (l *Linux) failure(id string) string {
	if l.Diagnose != nil {
		if text := l.Diagnose(); text != "" {
			return text
		}
	}
	if l.unresolved[id] {
		return unresolvedFailure
	}
	return unansweredFailure
}

func (l *Linux) Refresh(ctx context.Context, vpns []*agentv1.Vpn) error {
	dns := l.serverDNS()
	defer dns.close()
	return l.refresh(ctx, vpns, dns)
}

func (l *Linux) refresh(ctx context.Context, vpns []*agentv1.Vpn, dns *serverDNS) error {
	if l.needsApply {
		return errNeedsApply
	}
	if l.missing() {
		l.closedTunnels(vpns)
		return l.nftKept(ctx, l.Rules(vpns))
	}
	l.followPresence(vpns)
	// What waits for a server or a VM comes after the plan, which closes
	// what no longer may pass.
	var later []func() error
	for _, v := range vpns {
		if resting(v) {
			v.Link = "off"
			v.Failure = ""
			v.Probe = ""
			l.forgetTries(v.Id)
			delete(l.reached, v.Id)
			continue
		}
		// Proved at the office, or no longer: the tunnel and the plan
		// follow at once.
		link := l.directLink(v)
		if link != l.applied[v.Id] {
			return errNeedsApply
		}
		if link != "" {
			v.Link, v.Failure, v.Probe = link, "", ""
			continue
		}
		// Any peer, a tunnel of IKEv2 having no key of WireGuard.
		h := l.VM.Handshake(v.Id)
		due := time.Since(l.lastTry[v.Id]) >= retryDelay(l.tries[v.Id])
		if !l.prepared[v.Id] {
			if due {
				l.tries[v.Id]++
				return errNeedsApply
			}
			continue
		}
		recent := h > 0 && time.Since(time.Unix(h, 0)) < 3*time.Minute
		// A tunnel tries from its first try down, or from the latest change
		// of network (Retry).
		if _, ok := l.since[v.Id]; !ok && !recent {
			l.since[v.Id] = time.Now()
		}
		if recent {
			l.forgetTries(v.Id)
			v.Link = "on"
			v.Failure = ""
			v.Probe = ""
			if v.ProbeSigner != "" {
				later = append(later, func() (err error) {
					v.Probe, err = l.signedProbe(ctx, v)
					return err
				})
			} else if v.ProbeUrl != "" {
				switch l.VM.Probe(v.Id) {
				case vpnvmv1.Probe_PROBE_REACHABLE:
					v.Probe = "reachable"
					if l.reached == nil {
						l.reached = map[string]reached{}
					}
					l.reached[v.Id] = reached{v.ProbeUrl, time.Now()}
					l.learnKey(v)
					l.learnAddress(v)
				case vpnvmv1.Probe_PROBE_UNREACHABLE:
					// A page that missed one answer, slow for a moment, stays
					// ticked: only shown, it decides nothing (ARCHITECTURE.md
					// 9.1).
					v.Probe = "unreachable"
					if r, ok := l.reached[v.Id]; ok && r.page == v.ProbeUrl && time.Since(r.at) < probeGrace {
						v.Probe = "reachable"
					}
				}
			}
		} else if refused := l.refusal(v); refused != "" || time.Since(l.since[v.Id]) > 20*time.Second {
			// Refused by its server, failed at once: waiting changes
			// nothing.
			delete(l.signed, v.Id)
			delete(l.reached, v.Id)
			v.Probe = ""
			v.Link = "failed"
			v.Failure = l.failure(v.Id)
			if refused != "" {
				v.Failure = refused
			}
		} else {
			delete(l.signed, v.Id)
			delete(l.reached, v.Id)
			v.Link = "connecting"
			v.Failure = ""
			v.Probe = ""
		}
		if recent || !due {
			continue
		}
		// Tried again later and later, up to a minute, whatever the
		// result: the state of the tunnel stays as it is meanwhile.
		l.lastTry[v.Id] = time.Now()
		l.tries[v.Id]++
		// The server may have moved: resolved again, it is given to the VM,
		// and the encrypted side reaches its new address only.
		later = append(later, func() error {
			if t := l.tunnels[v.Id]; t != nil {
				endpoint, err := dns.resolveEndpoint(ctx, v.Endpoint)
				l.unresolved[v.Id] = err != nil
				if err == nil && endpoint != t.Endpoint {
					t.Endpoint = endpoint
					if err := l.VM.Configure(ctx, l.vmConfig(vpns)); err != nil {
						return err
					}
				}
			}
			if v.Link == "failed" {
				v.Failure = l.failure(v.Id)
				if refused := l.refusal(v); refused != "" {
					v.Failure = refused
				}
			}
			return nil
		})
	}
	if err := l.applyPlan(ctx, vpns); err != nil {
		l.needsApply = true
		return err
	}
	if l.TimeServers != nil {
		if err := l.resolveTime(ctx, dns); err != nil {
			return err
		}
	} else if l.NetworkVM && l.Upstream != nil {
		l.tick(ctx, dns)
	}
	for _, step := range later {
		if err := step(); err != nil {
			l.needsApply = true
			return err
		}
	}
	// With the addresses found meanwhile; the same plan costs nothing.
	if err := l.applyPlan(ctx, vpns); err != nil {
		l.needsApply = true
		return err
	}
	if err := l.nftKept(ctx, l.Rules(vpns)); err != nil {
		// An unsuccessful rule update must not leave a previously open
		// environment online with stale authorization.
		for i, env := range l.Environments {
			if env != "" {
				_ = l.ip(ctx, "link", "set", "dev", Tap(i), "down")
			}
		}
		l.needsApply = true
		return err
	}
	if l.TimeServers != nil && vpns != nil {
		l.startTime(ctx)
	}
	return nil
}

// Rules is the ruleset of nftables of the host: the plan of each
// environment is the firewall VM's (package gate), the host only routing
// its uplink and, behind it, keeping its own traffic to its link.
func (l *Linux) Rules(vpns []*agentv1.Vpn) string {
	rules := uplinkRules(vpns != nil, l.NetworkVM, l.ExtraLinks)
	if l.TimeServers != nil {
		rules += l.timeRules(vpns != nil)
	}
	return rules
}

// EnableForwarding is explicit agent startup setup, not a UI operation.
func EnableForwarding() error {
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)
}

// DNSSource is the address the DNS of the tunnel id is asked from, its own
// among vpnvm.DNSSources, kept while the connection exists: the VPN VM
// sends the names asked from it into that tunnel alone, even when another
// tunnel has the same DNS (ARCHITECTURE.md 11.6.3). Kept, a
// connection removed shifts no other one while the firewall VM still has
// the former plan.
func (l *Linux) DNSSource(id string) string { return vpnvm.DNSSource(l.slot(id)) }

// slot is that of the addresses of the tunnel id, the first free one, kept
// while the connection exists.
func (l *Linux) slot(id string) int {
	if l.sources == nil {
		l.sources = map[string]int{}
	}
	slot, ok := l.sources[id]
	if !ok {
		used := map[int]bool{}
		for _, s := range l.sources {
			used[s] = true
		}
		for slot = 0; used[slot]; slot++ {
		}
		l.sources[id] = slot
	}
	return slot
}

// source is DNSSource for a route through the tunnel id, none for a route
// directly by the network.
func (l *Linux) source(id string, direct bool) string {
	if direct {
		return ""
	}
	return l.DNSSource(id)
}

// releaseSource frees the addresses of a connection removed.
func (l *Linux) releaseSource(id string) { delete(l.sources, id) }

// releases tells whether applying vpns frees the addresses of a connection
// no longer among them.
func (l *Linux) releases(vpns []*agentv1.Vpn) bool {
	for id := range l.sources {
		if !slices.ContainsFunc(vpns, func(v *agentv1.Vpn) bool { return v.Id == id }) {
			return true
		}
	}
	return false
}

// probeGrace is how long the page of a tunnel stays ticked after its last
// answer, about two probes of the VPN VM (30 s each) missed in a row.
const probeGrace = 75 * time.Second

// reached is when a page last answered, for that page only.
type reached struct {
	page string
	at   time.Time
}

// portalTap makes the tap of the captive portal VM, owned by the session as
// those of the environments, joined to the firewall VM without address.
func (l *Linux) portalTap(ctx context.Context) error {
	if err := l.ip(ctx, "link", "show", "dev", fwvm.PortalTap); err != nil {
		if err := l.ip(ctx, "tuntap", "add", "dev", fwvm.PortalTap, "mode", "tap", "user", strconv.FormatUint(uint64(l.UID), 10)); err != nil {
			return err
		}
	}
	return l.ip(ctx, "link", "set", "dev", fwvm.PortalTap, "up")
}
