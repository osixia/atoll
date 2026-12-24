package main

import (
	"encoding/base64"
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

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/conntrack"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/probesign"
)

// Each tunnel has its routing table, from firstTable in the order of the
// configuration, and the rules that lead to it, from firstRule: the
// environments that use it, by their address, and the DNS of the tunnel
// that osixia-atoll-agent asks.
const (
	firstTable = 1000
	firstRule  = 1000
)

// tunnels holds the tunnels mounted and the rules that lead to them.
type tunnels struct {
	mu         sync.Mutex
	config     *vpnvmv1.Config
	generation uint64
	failed     bool
	command    func(string, string, ...string) (string, error)
	rules      []int
	// clear is the link of the clear side (setUp): the environments and
	// the DNS reach a tunnel from it only.
	clear  string
	probes probes
	// changed wakes the probes at each configuration.
	changed chan struct{}
	// charon is the engine of IKEv2 while a tunnel of IKEv2 is configured
	// (ikev2.go); loaded, what it was given of each tunnel, to start again
	// those that changed.
	charon *exec.Cmd
	// charonEnded is closed once charon ended.
	charonEnded chan struct{}
	loaded      map[string]loadedIKE
	// vici is the socket of charon in tests (listSAs).
	vici string
	// up and vips are, for each tunnel of IKEv2 up at the latest status,
	// when it was seen so and the address its server gave: its probe asks
	// from it (probeView).
	up   map[string]int64
	vips map[string]string
	// given are the addresses put on the interfaces of the tunnels of
	// IKEv2, whose destinations are open (address.go).
	given map[string]string
	// notify is the subscription to the messages of failure of charon
	// (notify.go).
	notify net.Conn
	// failures are why each tunnel of IKEv2 is down, as charon tells it
	// (notify.go), under their own lock: charon waits for its messages to
	// be read while this agent, holding mu, waits for swanctl.
	failuresMu sync.Mutex
	failures   map[string]vpnvmv1.TunnelFailure
	// retried is when each tunnel without algorithms in common with its
	// server was started for the last time (retryAlgorithms).
	retried map[string]time.Time
	// stale are the addresses of environments whose tracked connections
	// are to be forgotten, those that began or stopped using the tunnels
	// (ARCHITECTURE.md 12.10), until done; forget does it,
	// conntrack.Forget but in tests.
	stale  map[netip.Addr]bool
	forget func([]netip.Addr) error
}

// probedTunnel is a tunnel with a probe and its latest handshake.
type probedTunnel struct {
	*vpnvmv1.Tunnel
	handshake int64
}

// probed are the tunnels of the configuration that have a probe.
func (t *tunnels) probed() []probedTunnel {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.config == nil || t.failed {
		return nil
	}
	var probed []probedTunnel
	for _, s := range tunnelStatuses(t.config.Tunnels, t.run) {
		for _, tunnel := range t.config.Tunnels {
			if tunnel.Id == s.Id && tunnel.Probe != "" {
				handshake := s.LatestHandshake
				if ikeKind(tunnel) {
					handshake = t.up[tunnel.Id]
				}
				probed = append(probed, probedTunnel{t.probeView(tunnel), handshake})
			}
		}
	}
	return probed
}

// apply mounts the tunnels of config, removes those it no longer lists and
// routes the traffic of each environment to the tunnels it uses only.
// Between the removal of the former rules and the addition of the new ones,
// the traffic of the clear side finds no tunnel and is refused.
func (t *tunnels) apply(config *vpnvmv1.Config) (err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.generation, t.failed = config.Generation, true
	defer func() { t.failed = err != nil }()
	if !sameProbeContexts(t.config, config) {
		if err := t.probes.reset(); err != nil {
			return err
		}
	}
	for _, p := range t.rules {
		if _, err := t.run(ip, "", "rule", "del", "priority", strconv.Itoa(p)); err != nil {
			return err
		}
	}
	t.rules = nil
	// No environment is routed now: those that start or stop using the
	// tunnels, an islet removed or the one that receives its index, have
	// their connections forgotten before any is routed again. The first
	// configuration needs none: the VM starts with an empty table.
	if t.config != nil {
		if err := t.forgetSources(t.config, config); err != nil {
			return err
		}
	}
	if err := t.endIKE(config.Tunnels); err != nil {
		return err
	}
	if t.config != nil {
		for _, old := range t.config.Tunnels {
			i := slices.IndexFunc(config.Tunnels, func(n *vpnvmv1.Tunnel) bool { return n.Id == old.Id })
			// Between WireGuard and IKEv2, its interface is of another type:
			// made again, unless its former tunnel never had it.
			gone := i < 0
			if !gone && ikeKind(old) != ikeKind(config.Tunnels[i]) {
				_, err := t.run(ip, "", "link", "show", "dev", vpnvm.Interface(old.Id))
				gone = err == nil
			}
			if gone {
				if _, err := t.run(ip, "", "link", "del", "dev", vpnvm.Interface(old.Id)); err != nil {
					return err
				}
			}
		}
	}
	t.config = config
	select {
	case t.changed <- struct{}{}:
	default:
	}
	var failed error
	rule := firstRule
	for i, tunnel := range config.Tunnels {
		table := strconv.Itoa(firstTable + i)
		mountOne := func() error { return mount(tunnel, table, t.run) }
		if ikeKind(tunnel) {
			mountOne = func() error { return mountIKE(tunnel, table, t.stillOpen(tunnel), t.run, t.sysctl) }
		}
		if err := mountOne(); err != nil {
			log.Printf("tunnel %s: %v", tunnel.Id, err)
			failed = err
			continue
		}
		for _, r := range tunnelRules(tunnel, t.clear) {
			args := append([]string{"rule", "add", "priority", strconv.Itoa(rule)}, r...)
			if _, err := t.run(ip, "", append(args, "lookup", table)...); err != nil {
				failed = err
				continue
			}
			t.rules = append(t.rules, rule)
			rule++
		}
	}
	if err := t.loadIKE(config.Tunnels); err != nil {
		log.Printf("IKEv2: %v", err)
		failed = err
	}
	return failed
}

// forgetSources forgets the connections tracked for the sources that are
// in former or next only, and for those still stale from a failure.
func (t *tunnels) forgetSources(former, next *vpnvmv1.Config) error {
	before, after := sources(former), sources(next)
	for a := range before {
		if !after[a] {
			t.markStale(a)
		}
	}
	for a := range after {
		if !before[a] {
			t.markStale(a)
		}
	}
	if len(t.stale) == 0 {
		return nil
	}
	addrs := make([]netip.Addr, 0, len(t.stale))
	for a := range t.stale {
		addrs = append(addrs, a)
	}
	forget := t.forget
	if forget == nil {
		forget = conntrack.Forget
	}
	if err := forget(addrs); err != nil {
		return err
	}
	clear(t.stale)
	return nil
}

func (t *tunnels) markStale(a netip.Addr) {
	if t.stale == nil {
		t.stale = map[netip.Addr]bool{}
	}
	t.stale[a] = true
}

// sources are the addresses of the environments that use a tunnel of
// config, checked by vpnvm.Validate.
func sources(config *vpnvmv1.Config) map[netip.Addr]bool {
	set := map[netip.Addr]bool{}
	for _, tunnel := range config.Tunnels {
		for _, s := range tunnel.Sources {
			if a, err := netip.ParseAddr(s); err == nil {
				set[a] = true
			}
		}
	}
	return set
}

// Guest assignments/keepalives do not change a probe's trust context. Keep
// its worker and latest result in that case, including during retries.
// A change of keys, destination, DNS or probe cancels old work before the
// routes change. Sorting avoids a reset for configuration order alone.
func sameProbeContexts(former, next *vpnvmv1.Config) bool {
	probed := func(c *vpnvmv1.Config) []*vpnvmv1.Tunnel {
		var tunnels []*vpnvmv1.Tunnel
		if c != nil {
			for _, t := range c.Tunnels {
				if t.Probe == "" {
					continue
				}
				copy := proto.Clone(t).(*vpnvmv1.Tunnel)
				copy.Sources, copy.DnsSource, copy.Keepalive = nil, "", 0
				tunnels = append(tunnels, copy)
			}
		}
		slices.SortFunc(tunnels, func(a, b *vpnvmv1.Tunnel) int { return strings.Compare(a.Id, b.Id) })
		return tunnels
	}
	return slices.EqualFunc(probed(former), probed(next), func(a, b *vpnvmv1.Tunnel) bool { return proto.Equal(a, b) })
}

// tunnelRules are the selectors of the rules that lead to the table of
// tunnel: the environments that use it, by their address; its DNS, asked
// from its own address only (vpnvm.DNSSource), so that another tunnel with
// the same DNS never receives these names; its probe, asked by the VM from
// the address of the tunnel. The environments and the DNS enter from the
// clear link only, the probe from the VM itself (iif lo): a server that
// sends into its tunnel a packet whose source is an environment or the
// address of another tunnel never has it routed into that other tunnel.
func tunnelRules(tunnel *vpnvmv1.Tunnel, clear string) [][]string {
	var rules [][]string
	for _, source := range tunnel.Sources {
		rules = append(rules, []string{"iif", clear, "from", source + "/32"})
	}
	for _, dns := range tunnel.Dns {
		if tunnel.DnsSource != "" {
			rules = append(rules, []string{"iif", clear, "from", tunnel.DnsSource + "/32", "to", dns + "/32"})
		}
	}
	if a, ok := tunnelAddress(tunnel); ok && tunnel.Probe != "" {
		rules = append(rules, []string{"iif", "lo", "from", a.String() + "/32"})
	}
	// The address of a tunnel of IKEv2 comes from its server once up: its
	// probe, bound to its interface, finds its table by it. Only what this
	// VM sends itself has an interface before its route, never what it
	// forwards for the environments.
	if ikeKind(tunnel) && tunnel.Probe != "" {
		rules = append(rules, []string{"oif", vpnvm.Interface(tunnel.Id)})
	}
	return rules
}

// mount sets up the interface of the tunnel and its routing table: the
// destinations of the tunnel, nothing else, the rules falling through to
// the next tunnel, then to the refusal of the clear side.
func mount(tunnel *vpnvmv1.Tunnel, table string, run func(string, string, ...string) (string, error)) error {
	dev := vpnvm.Interface(tunnel.Id)
	if _, err := run(ip, "", "link", "show", "dev", dev); err != nil {
		if _, err := run(ip, "", "link", "add", "dev", dev, "type", "wireguard"); err != nil {
			return err
		}
	}
	key := base64.StdEncoding.EncodeToString
	// WireGuard marks its encrypted UDP packets. Those may retain the UID
	// of the originating worker; only the privileged configurator can set
	// this mark (the worker has neither CAP_NET_ADMIN nor CAP_NET_RAW).
	text := "[Interface]\nPrivateKey = " + key(tunnel.PrivateKey) + "\nFwMark = 0x41544f4c\n[Peer]\nPublicKey = " + key(tunnel.PeerKey) + "\nEndpoint = " + tunnel.Endpoint + "\n"
	if len(tunnel.PresharedKey) > 0 {
		text += "PresharedKey = " + key(tunnel.PresharedKey) + "\n"
	}
	if len(tunnel.AllowedIps) > 0 {
		text += "AllowedIPs = " + strings.Join(tunnel.AllowedIps, ", ") + "\n"
	}
	if tunnel.Keepalive > 0 {
		text += "PersistentKeepalive = " + strconv.Itoa(int(tunnel.Keepalive)) + "\n"
	}
	// syncconf keeps the session of a tunnel whose keys did not change: a new
	// configuration does not cut it. Without udev, /dev has no stdin link.
	if _, err := run(wg, text, "syncconf", dev, "/proc/self/fd/0"); err != nil {
		return err
	}
	if _, err := run(ip, "", "address", "flush", "dev", dev); err != nil {
		return err
	}
	for _, a := range tunnel.Addresses {
		if _, err := run(ip, "", "address", "add", a, "dev", dev); err != nil {
			return err
		}
	}
	if _, err := run(ip, "", "link", "set", "dev", dev, "mtu", "1380", "up"); err != nil {
		return err
	}
	// On a first configuration the FIB table does not exist yet, and ip
	// reports that as a failed flush. Create it with a closed default first,
	// so that a real flush failure can be refused rather than ignored.
	if _, err := run(ip, "", "route", "replace", "unreachable", "default", "table", table, "metric", "32760"); err != nil {
		return err
	}
	if _, err := run(ip, "", "route", "flush", "table", table); err != nil {
		return err
	}
	for _, p := range tunnel.AllowedIps {
		if _, err := run(ip, "", "route", "add", p, "dev", dev, "table", table); err != nil {
			return err
		}
	}
	return nil
}

// status is the latest handshake of each tunnel of the configuration.
func (t *tunnels) status() *vpnvmv1.VmMessage {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := &vpnvmv1.Status{Generation: t.generation, Failed: t.failed}
	if t.config != nil {
		s.Tunnels = tunnelStatuses(t.config.Tunnels, t.run)
		ike := t.ikeStatuses(t.config.Tunnels)
		t.retryAlgorithms(t.config.Tunnels)
		for i, tunnel := range t.config.Tunnels {
			s.Tunnels[i].Probe, s.Tunnels[i].ProbeKey, s.Tunnels[i].ProbeAddress = t.probes.result(tunnel)
			s.Tunnels[i].Challenge, s.Tunnels[i].Answer = t.probes.signedAnswer(tunnel)
			if ikeKind(tunnel) {
				s.Tunnels[i].LatestHandshake = ike[tunnel.Id]
				s.Tunnels[i].Failure = t.failure(tunnel.Id)
			}
		}
	}
	return &vpnvmv1.VmMessage{Body: &vpnvmv1.VmMessage_Status{Status: s}}
}

// challenge asks the signed probe of its tunnel with the challenge c of
// osixia-atoll-agent, at once.
func (t *tunnels) run(path, input string, args ...string) (string, error) {
	if t.command != nil {
		return t.command(path, input, args...)
	}
	return run(path, input, args...)
}

// sysctl writes a setting of the kernel of the VM; in tests, it goes to
// command as the path "sysctl", the value as its input.
func (t *tunnels) sysctl(path, value string) error {
	if t.command != nil {
		_, err := t.command("sysctl", value, path)
		return err
	}
	return os.WriteFile(path, []byte(value), 0)
}

func (t *tunnels) challenge(c *vpnvmv1.Challenge) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.config == nil || t.failed || len(c.Value) != probesign.ChallengeSize {
		return
	}
	for _, tunnel := range t.config.Tunnels {
		if tunnel.Id == c.Tunnel && tunnel.ProbeSigned {
			t.probes.answer(t.probeView(tunnel), slices.Clone(c.Value))
		}
	}
}
