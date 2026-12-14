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
	resolvers []netip.Addr
	// why it is wanted or not, logged when it changes.
	why string
}

func (w nat64Want) key() string {
	parts := make([]string, len(w.resolvers))
	for i, r := range w.resolvers {
		parts[i] = r.String()
	}
	return strings.Join(parts, " ")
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
}

// follow starts, changes or stops the translation for w, without waiting:
// the prefix is asked of the network and tayga started meanwhile. It
// returns the translation running, nil while none does.
func (x *translator) follow(w nat64Want) *translation {
	x.mu.Lock()
	defer x.mu.Unlock()
	if w.why != x.why {
		x.why = w.why
		log.Printf("nat64: %s", w.why)
	}
	key := w.key()
	if key != x.want {
		x.want, x.failed = key, time.Time{}
		if x.stop != nil {
			x.stop()
			x.stop, x.current = nil, nil
		}
	}
	if key != "" && x.current == nil && !x.busy && time.Since(x.failed) > taygaRetry {
		x.busy = true
		go x.start(key, w)
	}
	return x.current
}

func (x *translator) start(key string, w nat64Want) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	prefix, err := discoverPrefix(ctx, w.resolvers)
	cancel()
	var t *translation
	var stop func()
	if err == nil {
		t = &translation{prefix: prefix, resolvers: w.resolvers[:min(len(w.resolvers), len(mappedResolvers))]}
		stop, err = runTayga(*t, x.lost(key))
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.busy = false
	if err != nil {
		log.Printf("nat64: %v", err)
		x.failed = time.Now()
		return
	}
	if key != x.want {
		stop()
		return
	}
	log.Printf("nat64: translating toward %s", prefix)
	x.current, x.stop = t, stop
}

// lost forgets the translation of key when tayga ends by itself: tried
// again after taygaRetry.
func (x *translator) lost(key string) func() {
	return func() {
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.want == key && x.current != nil {
			log.Printf("nat64: tayga ended")
			x.current, x.stop, x.failed = nil, nil, time.Now()
		}
	}
}

// discoverPrefix asks the resolvers of the network for ipv4only.arpa (RFC
// 7050): a NAT64 synthesizes its prefix before the IPv4 of the name.
func discoverPrefix(ctx context.Context, resolvers []netip.Addr) (netip.Prefix, error) {
	for _, r := range resolvers {
		server := netip.AddrPortFrom(r, 53).String()
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server)
		}}
		ask, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := resolver.LookupNetIP(ask, "ip6", "ipv4only.arpa.")
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, ok := nat64Prefix(a); ok {
				return p, nil
			}
		}
	}
	return netip.Prefix{}, errors.New("the network announces no NAT64")
}

// nat64Prefix is the prefix of a, an address the NAT64 of the network
// synthesized for ipv4only.arpa: a /96 before 192.0.0.170 or 192.0.0.171,
// never one of the VM, of the link, nor a special one. The answer comes
// from the network, untrusted: a false prefix only sends the translated
// traffic elsewhere on the network, as its router could.
func nat64Prefix(a netip.Addr) (netip.Prefix, bool) {
	a = a.WithZone("")
	if !a.Is6() || a.Is4In6() {
		return netip.Prefix{}, false
	}
	b := a.As16()
	if b[12] != 192 || b[13] != 0 || b[14] != 0 || (b[15] != 170 && b[15] != 171) {
		return netip.Prefix{}, false
	}
	var p [16]byte
	copy(p[:12], b[:12])
	pa := netip.AddrFrom16(p)
	if pa.IsLoopback() || pa.IsUnspecified() || pa.IsMulticast() || pa.IsLinkLocalUnicast() || ownPrefix.Contains(pa) ||
		netip.MustParsePrefix("::/96").Contains(pa) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(pa, 96), true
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
