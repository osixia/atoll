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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/frame"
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
	environments, err := setUp()
	if err != nil {
		// Without its links, the VM carries nothing: osixia-atoll-agent starts it
		// again.
		log.Fatalf("links: %v", err)
	}
	f := &firewall{gate: &gate.Gate{Links: environments, Run: run, Uplink: fwvm.Uplink}}
	// Closed until the first plan.
	if err := f.gate.Close(context.Background()); err != nil {
		log.Fatalf("closing: %v", err)
	}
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
// of the gateways, and routes by the uplink by default. It returns the
// number of links of environments.
func setUp() ([]int, error) {
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0); err != nil {
		return nil, err
	}
	return setUpLinks()
}

func setUpLinks() ([]int, error) {
	bits := fmt.Sprintf("/%d", fwvm.LinkBits)
	links := []struct{ mac, name, address string }{
		{fwvm.ClearMAC, vpnvm.ClearTap, vpnvm.ClearHost + bits},
		{fwvm.EncryptedMAC, vpnvm.EncryptedTap, vpnvm.EncryptedHost + bits},
		{fwvm.UplinkMAC, fwvm.Uplink, fwvm.UplinkVM + bits},
	}
	// Every link the host plugged, by its index, holes kept: an islet
	// removed leaves its index free.
	var environments []int
	for i := range fwvm.MaxEnvironments {
		if _, err := byMAC(fwvm.EnvironmentMAC(i)); err != nil {
			continue
		}
		links = append(links, struct{ mac, name, address string }{fwvm.EnvironmentMAC(i), gate.Tap(i), gate.Gateway(i) + bits})
		environments = append(environments, i)
	}
	for _, l := range links {
		dev, err := byMAC(l.mac)
		if err != nil {
			return nil, err
		}
		for _, args := range [][]string{
			{"link", "set", "dev", dev, "name", l.name},
			{"address", "add", l.address, "dev", l.name},
			{"link", "set", "dev", l.name, "up"},
		} {
			if _, err := run(context.Background(), ip, "", args...); err != nil {
				return nil, err
			}
		}
	}
	// The addresses the DNS of each tunnel is asked from, one per tunnel,
	// beside its own on the clear side (vpnvm.DNSSources).
	for slot := range vpnvm.MaxTunnels {
		if _, err := run(context.Background(), ip, "", "address", "add", vpnvm.DNSSource(slot)+"/32", "dev", vpnvm.ClearTap); err != nil {
			return nil, err
		}
	}
	_, err := run(context.Background(), ip, "", "route", "add", "default", "via", fwvm.UplinkHost, "dev", fwvm.Uplink)
	return environments, err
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
}

// apply applies plan, or keeps everything closed if it is invalid or fails.
func (f *firewall) apply(plan *fwvmv1.Plan) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// A link plugged or unplugged first: the plan then applies whole, never
	// as a widening of the former one.
	err := fwvm.Validate(plan)
	relinked := false
	if err == nil {
		relinked, err = f.syncLinks(plan)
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
	if err == nil {
		if widening {
			err = f.gate.Open(context.Background(), plan)
		} else {
			err = f.gate.Apply(context.Background(), plan)
		}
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
			plan := m.GetPlan()
			if plan == nil {
				failed <- errors.New("empty message")
				return
			}
			f.apply(plan)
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

// syncLinks follows the environments of an open plan (ARCHITECTURE.md
// 12.10): the link of one the plan names and the host has plugged since
// the start is set up and served; that of one it no longer names is no
// longer served, before the host unplugs it. A closed plan names none and
// changes nothing. The caller holds f.mu.
func (f *firewall) syncLinks(plan *fwvmv1.Plan) (bool, error) {
	if plan.Closed {
		return false, nil
	}
	var links []int
	for _, e := range plan.Environments {
		i := int(e.Index)
		if slices.Contains(f.gate.Links, i) {
			links = append(links, i)
			continue
		}
		// Not plugged yet: left out until a plan after it.
		if _, err := byMAC(fwvm.EnvironmentMAC(i)); err != nil {
			continue
		}
		if err := setUpLink(fwvm.EnvironmentMAC(i), gate.Tap(i), gate.Gateway(i)+fmt.Sprintf("/%d", fwvm.LinkBits)); err != nil {
			return false, err
		}
		links = append(links, i)
	}
	slices.Sort(links)
	if slices.Equal(links, f.gate.Links) {
		return false, nil
	}
	f.gate.Links = links
	if f.services == nil {
		return true, nil
	}
	return true, f.services.setLinks(context.Background(), links)
}
