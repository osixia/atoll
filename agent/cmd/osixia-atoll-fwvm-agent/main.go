// Command osixia-atoll-fwvm-agent is the init of the firewall system VM (ARCHITECTURE.md
// 11.6.3), started by package vminit. It takes over the links of the
// environments and of the VPN VM, keeps them closed until osixia-atoll-agent sends
// a plan over the virtio-serial port fwvm.Port, then applies each plan
// (package gate) and answers the DHCP and DNS of the environments as the
// plan says.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/conntrack"
	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/frame"
	"google.golang.org/protobuf/proto"
)

// ip and nft, of iproute2 and nftables (scripts/build-fwvm.sh), where
// package gate runs them.
const ip = "/usr/sbin/ip"

// The state of the VM is sent at least every heartbeat, so that osixia-atoll-agent
// knows the VM is alive.
const heartbeat = 2 * time.Second

func main() {
	if len(os.Args) > 1 && os.Args[1] == servicesMode {
		if err := serveGuestServices(); err != nil {
			log.Fatal(err)
		}
		return
	}
	kernel := vminit.Start("osixia-atoll-fwvm-agent: ")
	environments := pluggedEnvironments()
	f := &firewall{gate: &gate.Gate{Links: environments, Run: run, Uplink: fwvm.Uplink}}
	// Closed until the first plan, and from before any link is up or
	// anything forwarded: the rules name the links, not their indexes.
	if err := f.gate.Close(context.Background()); err != nil {
		log.Fatalf("closing: %v", err)
	}
	if err := setUp(environments); err != nil {
		// Without its links, the VM carries nothing: osixia-atoll-agent starts it
		// again.
		log.Fatalf("links: %v", err)
	}
	var err error
	f.services, err = startGuestServices(environments)
	if err != nil {
		log.Fatalf("DHCP and DNS: %v", err)
	}
	hello := &fwvmv1.VmMessage{Body: &fwvmv1.VmMessage_Hello{Hello: &fwvmv1.Hello{Kernel: kernel}}}
	for {
		if err := serve(hello, f); err != nil {
			log.Print(err)
		}
		time.Sleep(time.Second)
	}
}

// setUp names the links as the host named them, gives them the addresses
// of the gateways, and routes by the uplink by default; forwarding starts
// last. The closed table, for the same environments, is loaded before.
func setUp(environments []int) error {
	if err := setUpLinks(environments); err != nil {
		return err
	}
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0)
}

// pluggedEnvironments are the links of environments the host plugged, by
// their index, holes kept: an islet removed leaves its index free.
func pluggedEnvironments() []int {
	var environments []int
	for i := range fwvm.MaxEnvironments {
		if _, err := byMAC(fwvm.EnvironmentMAC(i)); err == nil {
			environments = append(environments, i)
		}
	}
	return environments
}

func setUpLinks(environments []int) error {
	bits := fmt.Sprintf("/%d", fwvm.LinkBits)
	links := []struct{ mac, name, address string }{
		{fwvm.ClearMAC, vpnvm.ClearTap, vpnvm.ClearHost + bits},
		{fwvm.EncryptedMAC, vpnvm.EncryptedTap, vpnvm.EncryptedHost + bits},
		{fwvm.UplinkMAC, fwvm.Uplink, fwvm.UplinkVM + bits},
	}
	for _, i := range environments {
		links = append(links, struct{ mac, name, address string }{fwvm.EnvironmentMAC(i), gate.Tap(i), gate.Gateway(i) + bits})
	}
	for _, l := range links {
		dev, err := byMAC(l.mac)
		if err != nil {
			return err
		}
		for _, args := range [][]string{
			{"link", "set", "dev", dev, "name", l.name},
			{"address", "add", l.address, "dev", l.name},
			{"link", "set", "dev", l.name, "up"},
		} {
			if _, err := run(context.Background(), ip, "", args...); err != nil {
				return err
			}
		}
	}
	// The addresses the DNS of each tunnel is asked from, one per tunnel,
	// beside its own on the clear side (vpnvm.DNSSources).
	for slot := range vpnvm.MaxTunnels {
		if _, err := run(context.Background(), ip, "", "address", "add", vpnvm.DNSSource(slot)+"/32", "dev", vpnvm.ClearTap); err != nil {
			return err
		}
	}
	// Those the tunnels of IKEv2 go out from, behind the VPN VM
	// (vpnvm.EncryptedSources).
	if _, err := run(context.Background(), ip, "", "route", "add", vpnvm.EncryptedSources.String(), "via", vpnvm.EncryptedVM, "dev", vpnvm.EncryptedTap); err != nil {
		return err
	}
	_, err := run(context.Background(), ip, "", "route", "add", "default", "via", fwvm.UplinkHost, "dev", fwvm.Uplink)
	return err
}

// byMAC finds the interface of address mac.
func byMAC(mac string) (string, error) {
	names, _ := filepath.Glob("/sys/class/net/*/address")
	for _, n := range names {
		if b, err := os.ReadFile(n); err == nil && strings.TrimSpace(string(b)) == mac {
			return filepath.Base(filepath.Dir(n)), nil
		}
	}
	return "", fmt.Errorf("no interface %s", mac)
}

// run runs a tool of the image with input as its standard input; without
// udev, /dev has no stdin link, which package gate names "-".
func run(ctx context.Context, path, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return "", fmt.Errorf("%s %s: %s", filepath.Base(path), strings.Join(args, " "), strings.TrimSpace(string(exit.Stderr)))
		}
		return "", err
	}
	return string(out), nil
}

// firewall applies the plans: plan is the one applied, nil while closed,
// which the DNS of the environments reads.
type firewall struct {
	mu         sync.Mutex
	gate       *gate.Gate
	plan       atomic.Pointer[fwvmv1.Plan]
	dns        gate.DNSQueries
	services   *guestServices
	generation uint64
	failed     bool
	// wanted is the latest plan given; until, on the clock no change of the
	// time moves, when the presence it rests on stops counting, which expiry
	// waits for (expire); withdrawn, that it did.
	wanted    *fwvmv1.Plan
	until     time.Time
	expiry    *time.Timer
	withdrawn bool
	// stale are the links whose tracked connections are to be forgotten,
	// those that entered or left the plan (ARCHITECTURE.md 12.10), until
	// done; forget does it, conntrack.Forget but in tests. The links of
	// the start need none: the VM starts with an empty table.
	stale  map[int]bool
	forget func([]netip.Addr) error
	// plugged, in tests, tells the links the host plugged, already set up.
	plugged func(int) bool
}

// give applies plan until its presence, if it rests on one, stops counting:
// given again meanwhile, its presence proved again, it only counts longer.
// Without osixia-atoll-agent, stopped or stuck, nothing goes directly by a
// network nobody checks (ARCHITECTURE.md 9.2).
func (f *firewall) give(plan *fwvmv1.Plan) {
	f.mu.Lock()
	defer f.mu.Unlock()
	left := min(time.Duration(plan.PresenceMs)*time.Millisecond, fwvm.PresenceTime)
	plan.PresenceMs = 0
	same := !f.failed && !f.withdrawn && proto.Equal(plan, f.wanted)
	if f.expiry != nil {
		f.expiry.Stop()
		f.expiry = nil
	}
	f.wanted, f.withdrawn = plan, false
	if plan.Presence != 0 {
		f.until = time.Now().Add(left)
		if left == 0 {
			f.withdrawn = true
			f.apply(fwvm.Withdrawn(plan))
			return
		}
		f.expiry = time.AfterFunc(left, f.expire)
		if same {
			return
		}
	}
	f.apply(plan)
}

// expire withdraws what rests on the presence of the plan wanted, unless it
// was given again meanwhile; failed, everything is closed already.
func (f *firewall) expire() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed || f.withdrawn || f.wanted.Presence == 0 || time.Now().Before(f.until) {
		return
	}
	log.Printf("plan %d: presence not proved again, direct access withdrawn", f.wanted.Generation)
	f.withdrawn = true
	f.apply(fwvm.Withdrawn(f.wanted))
}

// apply applies plan, or keeps everything closed if it is invalid or fails;
// with f.mu held.
func (f *firewall) apply(plan *fwvmv1.Plan) {
	// A link plugged or unplugged first: the plan then applies whole, never
	// as a widening of the former one.
	err := fwvm.Validate(plan)
	relinked := false
	var left []int
	if err == nil {
		relinked, left, err = f.syncLinks(plan)
	}
	former := f.plan.Load()
	widening := err == nil && !relinked && former != nil && !former.Closed && fwvm.Widens(former, plan) && f.gate.SameRouting(former, plan)
	// Revoke DNS before closing/changing the packet gate: neither a new
	// question nor an exchange of the old plan may use the changing routes.
	if !widening {
		f.plan.Store(nil)
		f.dns.Close()
	}
	f.generation, f.failed = plan.Generation, false
	if err == nil && f.services != nil && !widening {
		// Confirm cancellation in the unprivileged process before changing
		// routes. R2 also applies across this new process boundary.
		err = f.services.Apply(context.Background(), &fwvmv1.Plan{Closed: true, Generation: plan.Generation})
	}
	// A link that enters is served only once the connections tracked for
	// its address, of the islet that had its index before, are forgotten.
	if err == nil {
		err = f.forgetStale(nil)
	}
	if err == nil {
		if widening {
			err = f.gate.Open(context.Background(), plan)
		} else {
			err = f.gate.Apply(context.Background(), plan)
		}
	}
	// Those of a link that left, again once its rules are gone: none
	// can be tracked anew.
	if err == nil {
		err = f.forgetStale(left)
	}
	if err == nil && f.services != nil {
		err = f.services.Apply(context.Background(), plan)
	}
	if err != nil {
		log.Printf("plan %d: %v; closed", plan.Generation, err)
		f.failed = true
		f.plan.Store(nil)
		f.dns.Close()
		if err := f.gate.Close(context.Background()); err != nil {
			// A gate that cannot be closed: the VM ends, and its links with it.
			log.Fatalf("closing: %v", err)
		}
		return
	}
	f.plan.Store(plan)
	if !plan.Closed && !widening {
		f.dns.Open()
	}
}

func (f *firewall) status() *fwvmv1.VmMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &fwvmv1.VmMessage{Body: &fwvmv1.VmMessage_Status{Status: &fwvmv1.Status{Generation: f.generation, Failed: f.failed}}}
}

// serve opens the port, says hello, applies each plan osixia-atoll-agent sends and
// reports what it applies, until the port fails, for instance when
// osixia-atoll-agent goes away; the latest plan stays applied meanwhile.
func serve(hello *fwvmv1.VmMessage, f *firewall) error {
	port, err := vminit.OpenPort(fwvm.Port)
	if err != nil {
		return err
	}
	defer port.Close()
	var write sync.Mutex
	send := func(m *fwvmv1.VmMessage) error {
		write.Lock()
		defer write.Unlock()
		return frame.Write(port, m, fwvm.MaxFrame)
	}
	if err := send(hello); err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() {
		for {
			var m fwvmv1.HostMessage
			if err := frame.Read(port, &m, fwvm.MaxFrame, nil); err != nil {
				failed <- err
				return
			}
			if c, ok := m.Body.(*fwvmv1.HostMessage_Clock); ok {
				vminit.SetClock(c.Clock)
				continue
			}
			plan := m.GetPlan()
			if plan == nil {
				failed <- errors.New("empty message")
				return
			}
			f.give(plan)
			if err := send(f.status()); err != nil {
				failed <- err
				return
			}
		}
	}()
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	for {
		select {
		case err := <-failed:
			return err
		case <-ticker.C:
			if err := send(f.status()); err != nil {
				return err
			}
		}
	}
}

// setUpLink names the interface of address mac as the host named it, gives
// it its address and brings it up.
func setUpLink(mac, name, address string) error {
	dev, err := byMAC(mac)
	if err != nil {
		return err
	}
	for _, args := range [][]string{
		{"link", "set", "dev", dev, "name", name},
		{"address", "add", address, "dev", name},
		{"link", "set", "dev", name, "up"},
	} {
		if _, err := run(context.Background(), ip, "", args...); err != nil {
			return err
		}
	}
	return nil
}

// plug sets up the link of index i if the host has plugged it, and tells
// whether it has.
func (f *firewall) plug(i int) (bool, error) {
	if f.plugged != nil {
		return f.plugged(i), nil
	}
	if _, err := byMAC(fwvm.EnvironmentMAC(i)); err != nil {
		return false, nil
	}
	return true, setUpLink(fwvm.EnvironmentMAC(i), gate.Tap(i), gate.Gateway(i)+fmt.Sprintf("/%d", fwvm.LinkBits))
}

// forgetStale forgets the connections tracked for the address of the
// links of again, marked stale first, and of every stale link, which
// stay so if it fails. The caller holds f.mu.
func (f *firewall) forgetStale(again []int) error {
	for _, i := range again {
		f.markStale(i)
	}
	if len(f.stale) == 0 {
		return nil
	}
	var addrs []netip.Addr
	for i := range f.stale {
		addrs = append(addrs, netip.MustParseAddr(gate.Guest(i)))
	}
	forget := f.forget
	if forget == nil {
		forget = conntrack.Forget
	}
	if err := forget(addrs); err != nil {
		return fmt.Errorf("forgetting the connections of a link: %w", err)
	}
	clear(f.stale)
	return nil
}

func (f *firewall) markStale(i int) {
	if f.stale == nil {
		f.stale = map[int]bool{}
	}
	f.stale[i] = true
}

// syncLinks follows the environments of an open plan (ARCHITECTURE.md
// 12.10): the link of one the plan names and the host has plugged since
// the start is set up and served; that of one it no longer names is no
// longer served, before the host unplugs it, and returned. Both are
// marked stale. A closed plan names none and changes nothing. The caller
// holds f.mu.
func (f *firewall) syncLinks(plan *fwvmv1.Plan) (bool, []int, error) {
	if plan.Closed {
		return false, nil, nil
	}
	var links []int
	for _, e := range plan.Environments {
		i := int(e.Index)
		if slices.Contains(f.gate.Links, i) {
			links = append(links, i)
			continue
		}
		// Not plugged yet: left out until a plan after it.
		plugged, err := f.plug(i)
		if err != nil {
			return false, nil, err
		}
		if plugged {
			links = append(links, i)
		}
	}
	slices.Sort(links)
	if slices.Equal(links, f.gate.Links) {
		return false, nil, nil
	}
	var left []int
	for _, i := range links {
		if !slices.Contains(f.gate.Links, i) {
			f.markStale(i)
		}
	}
	for _, i := range f.gate.Links {
		if !slices.Contains(links, i) {
			f.markStale(i)
			left = append(left, i)
		}
	}
	f.gate.Links = links
	if f.services == nil {
		return true, left, nil
	}
	return true, left, f.services.setLinks(context.Background(), links)
}
