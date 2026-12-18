package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// A network that offers only IPv6 (ARCHITECTURE.md 11.6.3): Osixia Atoll
// stays in IPv4, and the VM translates what leaves toward the NAT64 of the
// network, by tayga (464XLAT, the client side). What it translates leaves
// from clatIPv4, masked by the rules of the links, and comes out of tayga
// from clatIPv6, masked again toward the card (links.go).
const (
	taygaPath = "/usr/sbin/tayga"
	clatDev   = "at-clat"
	// clatIPv4, the address of the VM toward tayga, and taygaIPv4, that of
	// tayga, in the range reserved for this use (192.0.0.0/29, RFC 7335);
	// the resolvers of the network take the next ones.
	clatIPv4  = "192.0.0.1"
	taygaIPv4 = "192.0.0.2"
	// clatIPv6 and taygaIPv6, in a private prefix of the VM, never seen by
	// the network.
	clatPrefix = "fd61:746f:6c6c::/96"
	clatIPv6   = "fd61:746f:6c6c::1"
	taygaIPv6  = "fd61:746f:6c6c::2"
	// clatMTU leaves room for the larger header of IPv6.
	clatMTU    = 1480
	taygaDir   = "/run/tayga"
	taygaRetry = time.Minute
)

// mappedResolvers are the IPv4 addresses the resolvers of the network take,
// as many as the plan of the firewall VM holds (fwvm.maxResolvers).
var mappedResolvers = []string{"192.0.0.3", "192.0.0.4", "192.0.0.5", "192.0.0.6"}

// ownPrefix is that of the VM, never a prefix of the network.
var ownPrefix = netip.MustParsePrefix("fd61:746f:6c6c::/48")

// nat64Want is what the network gives that decides the translation: the
// IPv6 resolvers to find the prefix with and to map. Empty, no translation.
type nat64Want struct {
	connection, iface string
	router            netip.Addr
	prefix            netip.Prefix // Live PREF64 of this connection, ahead of DNS.

	resolvers []netip.Addr
	// why it is wanted or not, logged when it changes.
	why string
}

func (w nat64Want) key() string {
	if len(w.resolvers) == 0 {
		return ""
	}
	parts := make([]string, len(w.resolvers))
	for i, r := range w.resolvers {
		parts[i] = r.String()
	}
	return strings.Join([]string{w.connection, w.iface, w.router.String(), w.prefix.String(), strings.Join(parts, " ")}, "|")
}

// translation is a translation running: the prefix of the NAT64 of the
// network and its resolvers, mapped in order to mappedResolvers.
type translation struct {
	prefix    netip.Prefix
	resolvers []netip.Addr
}

// config is the configuration of tayga for t.
func (t translation) config() string {
	var b strings.Builder
	fmt.Fprintf(&b, "tun-device %s\nipv4-addr %s\nipv6-addr %s\nprefix %s\nmap %s %s\n", clatDev, taygaIPv4, taygaIPv6, t.prefix, clatIPv4, clatIPv6)
	for i, r := range t.resolvers {
		fmt.Fprintf(&b, "map %s %s\n", mappedResolvers[i], r)
	}
	return b.String()
}

// mapped are the IPv4 addresses of the resolvers of t.
func (t translation) mapped() []string {
	return slices.Clone(mappedResolvers[:len(t.resolvers)])
}

// translator runs tayga while the network asks for it, one translation at
// a time; the status of the VM reads what runs (current), every heartbeat.
type translator struct {
	mu      sync.Mutex
	why     string
	want    string
	current *translation
	busy    bool
	failed  time.Time
	stop    func()
	cancel  context.CancelFunc
	missing bool
}

// A timeout, a local startup failure or a pending discovery is not evidence
// that the network lacks translation.
func (x *translator) unavailable() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.missing
}

var errNoNAT64 = errors.New("the network announces no NAT64")

func (x *translator) follow(w nat64Want) *translation {
	return x.followWith(w, discoverPrefix, runTayga)
}

type discovery func(context.Context, []netip.Addr) (netip.Prefix, error)
type launch func(translation, func()) (func(), error)

// Only one setup may own the tunnel. A change of connection or a newly
// advertised prefix cancels the previous discovery, even with identical DNS.
func (x *translator) followWith(w nat64Want, discover discovery, run launch) *translation {
	x.mu.Lock()
	defer x.mu.Unlock()
	if w.why != x.why {
		x.why = w.why
		log.Printf("nat64: %s", w.why)
	}
	key := w.key()
	if key != x.want {
		x.want, x.failed, x.missing = key, time.Time{}, false
		if x.cancel != nil {
			x.cancel()
		}
		if x.stop != nil {
			x.stop()
			x.stop, x.current = nil, nil
		}
	}
	if key != "" && x.current == nil && !x.busy && time.Since(x.failed) > taygaRetry {
		ctx, cancel := context.WithCancel(context.Background())
		x.busy, x.cancel = true, cancel
		go func() {
			defer cancel()
			x.start(ctx, w, discover, run)
		}()
	}
	return x.current
}

func (x *translator) start(ctx context.Context, w nat64Want, discover discovery, run launch) {
	t := &translation{prefix: w.prefix}
	var err error
	if !t.prefix.IsValid() {
		ask, cancel := context.WithTimeout(ctx, 10*time.Second)
		t.prefix, err = discover(ask, w.resolvers)
		cancel()
	}
	if err == nil {
		for _, r := range w.resolvers {
			if !t.prefix.Contains(r) && !ownPrefix.Contains(r) && len(t.resolvers) < len(mappedResolvers) {
				t.resolvers = append(t.resolvers, r)
			}
		}
		if !validNAT64Prefix(t.prefix) || len(t.resolvers) == 0 {
			err = errors.New("invalid or overlapping network translation")
		}
	}
	var stop func()
	// The process may exit even before run returns.
	exited := false
	if err == nil && ctx.Err() == nil {
		stop, err = run(*t, func() {
			x.mu.Lock()
			defer x.mu.Unlock()
			exited = true
			if x.current == t {
				log.Printf("nat64: tayga ended")
				x.current, x.stop, x.failed = nil, nil, time.Now()
			}
		})
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.busy, x.cancel = false, nil
	if ctx.Err() != nil {
		if stop != nil {
			stop()
		}
		return
	}
	if err != nil || exited {
		if err != nil {
			log.Printf("nat64: %v", err)
		}
		x.failed = time.Now()
		x.missing = errors.Is(err, errNoNAT64)
		return
	}
	log.Printf("nat64: translating toward %s", t.prefix)
	x.current, x.stop, x.missing = t, stop, false
}

// discoverPrefix asks the resolvers of the network for ipv4only.arpa (RFC
// 7050): a NAT64 synthesizes its prefix before the IPv4 of the name.
func discoverPrefix(ctx context.Context, resolvers []netip.Addr) (netip.Prefix, error) {
	var transient error
	for _, r := range resolvers {
		server := netip.AddrPortFrom(r, 53).String()
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server)
		}}
		ask, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := resolver.LookupNetIP(ask, "ip6", "ipv4only.arpa.")
		cancel()
		if err != nil {
			var dns *net.DNSError
			if !errors.As(err, &dns) || !dns.IsNotFound {
				transient = err
			}
			continue
		}
		for _, a := range addrs {
			if p, ok := nat64Prefix(a); ok {
				return p, nil
			}
		}
	}
	if transient != nil {
		return netip.Prefix{}, transient
	}
	return netip.Prefix{}, errNoNAT64
}

// runTayga sets up the translation of t and starts tayga; stop undoes it.
// ended is called when tayga ends by itself.
func runTayga(t translation, ended func()) (stop func(), err error) {
	if err := os.MkdirAll(taygaDir, 0o700); err != nil {
		return nil, err
	}
	conf := taygaDir + "/tayga.conf"
	if err := os.WriteFile(conf, []byte(t.config()), 0o600); err != nil {
		return nil, err
	}
	undo := func() {
		_ = run(ip, "", "route", "del", "default", "dev", clatDev)
		_ = run(taygaPath, "", "--rmtun", "-c", conf)
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("0"), 0)
	}
	_ = run(taygaPath, "", "--rmtun", "-c", conf)
	steps := [][]string{
		{taygaPath, "--mktun", "-c", conf},
		{ip, "link", "set", "dev", clatDev, "up"},
		{ip, "address", "add", clatIPv4 + "/32", "dev", clatDev},
		{ip, "-6", "route", "replace", clatPrefix, "dev", clatDev},
		// Before the routes of NetworkManager, whose metric starts at 100;
		// the local network keeps its own, more precise.
		{ip, "route", "replace", "default", "dev", clatDev, "mtu", fmt.Sprint(clatMTU), "metric", "10"},
	}
	for _, s := range steps {
		if err := run(s[0], "", s[1:]...); err != nil {
			undo()
			return nil, err
		}
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0); err != nil {
		undo()
		return nil, err
	}
	cmd := exec.Command(taygaPath, "-n", "-c", conf)
	if err := cmd.Start(); err != nil {
		undo()
		return nil, err
	}
	done := make(chan struct{})
	var once sync.Once
	stopped := false
	var mu sync.Mutex
	go func() {
		_ = cmd.Wait()
		close(done)
		mu.Lock()
		asked := stopped
		mu.Unlock()
		if !asked {
			once.Do(undo)
			ended()
		}
	}()
	return func() {
		mu.Lock()
		stopped = true
		mu.Unlock()
		_ = cmd.Process.Kill()
		<-done
		once.Do(undo)
	}, nil
}
