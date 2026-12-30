package fwvm

import (
	"context"
	"errors"
	"fmt"
	"github.com/osixia/atoll/agent/internal/envlist"
	"log"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/frame"
	"google.golang.org/protobuf/proto"
)

// The interfaces of the host to the links of the VM: one per environment,
// facing its tap, two facing the VPN VM, and the uplink.
func EnvironmentTap(index int) string { return fmt.Sprintf("at-fw%d", index) }

const (
	ClearTap     = "at-fwc"
	EncryptedTap = "at-fwe"
	// HostTap is the link of the computer itself, after the environments:
	// the computer goes out by it while the network VM holds the cards
	// (Config.UplinkTo), as one environment more, of index HostIndex
	// (ARCHITECTURE.md 11.6.3).
	HostTap = "at-fwh"
	// PortalTap is the interface of the host the captive portal VM plugs
	// into (Config.Portal), joined to its link, the last environment of the
	// VM; vpn.Linux creates it, owned by the session as those of the
	// environments.
	PortalTap = "at-portal"
)

// The VM sends its state at least every 2 s: silent for silence, it is
// started again, its starts spaced out while it keeps failing
// (sysvm.Restarts).
const silence = 15 * time.Second

// Config describes the VM.
type Config struct {
	// Name of the libvirt domain.
	Name string
	// Kernel and Initramfs are the image (scripts/build-fwvm.sh).
	Kernel, Initramfs string
	// Console receives the serial console of the VM.
	Console   string
	MemoryMiB int
	// Environments are the indices of the environments, each with its link,
	// stable, with holes where an islet was removed (envlist).
	Environments []int
	// UplinkTo is the interface of the host to the network VM that tc joins
	// the uplink to, without address on the host, the computer then going
	// out through the VM by HostTap; empty without network VM, the host
	// routing the uplink toward its cards, and going out by them.
	UplinkTo string
	// Portal: the captive portal VM goes out through the VM too, as one
	// environment more, of index PortalIndex, kept to the web
	// (ARCHITECTURE.md 9.4).
	Portal bool
}

// HostIndex and PortalIndex are the indices of the computer and of the
// captive portal VM, the last two, never those of an environment.
const (
	HostIndex   = envlist.HostIndex
	PortalIndex = envlist.PortalIndex
)

// pairs are the interfaces of the host that tc joins, the frames of each
// going out by the other without the host reading them: the tap of each
// environment and its link to the VM, the links of the VPN VM and of the
// firewall VM.
func (c Config) pairs() [][2]string {
	pairs := [][2]string{{vpnvm.ClearTap, ClearTap}, {vpnvm.EncryptedTap, EncryptedTap}}
	for _, i := range c.Environments {
		pairs = append(pairs, [2]string{gate.Tap(i), EnvironmentTap(i)})
	}
	if c.UplinkTo != "" {
		pairs = append(pairs, [2]string{Uplink, c.UplinkTo})
	}
	if c.Portal {
		pairs = append(pairs, [2]string{PortalTap, EnvironmentTap(PortalIndex)})
	}
	return pairs
}

// DomainXML is the libvirt definition of the VM: the kernel loaded directly,
// no disk, no display, the port to osixia-atoll-agent, whose socket libvirt places
// itself, the randomness of the host, and its links, on interfaces of the
// host that osixia-atoll-agent creates. It is destroyed, never rebooted: osixia-atoll-agent
// starts it again from its image.
// Without a USB controller, which libvirt adds unless told.
func DomainXML(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<domain type='kvm'>
  <name>%s</name>
  <memory unit='MiB'>%d</memory>
  <vcpu>1</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <kernel>%s</kernel>
    <initrd>%s</initrd>
    <cmdline>%s</cmdline>
  </os>
  <features><acpi/></features>
  %s
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <on_crash>destroy</on_crash>
  %s
  <devices>
    <controller type='usb' model='none'/>
    <controller type='virtio-serial'/>
    <channel type='unix'>
      <source mode='bind'/>
      <target type='virtio' name='%s'/>
    </channel>
    <serial type='pty'><log file='%s' append='off'/></serial>
`, sysvm.Escape(c.Name), c.MemoryMiB, sysvm.Escape(c.Kernel), sysvm.Escape(c.Initramfs), sysvm.KernelArgs, sysvm.ClockXML, sysvm.FirewallAccount.Seclabel(), Port, sysvm.Escape(c.Console))
	link := func(mac, tap string) {
		fmt.Fprintf(&b, "    <interface type='ethernet'><mac address='%s'/><target dev='%s' managed='no'/><model type='virtio'/></interface>\n", mac, tap)
	}
	for _, i := range c.Environments {
		link(EnvironmentMAC(i), EnvironmentTap(i))
	}
	link(EnvironmentMAC(HostIndex), HostTap)
	if c.Portal {
		link(EnvironmentMAC(PortalIndex), EnvironmentTap(PortalIndex))
	}
	link(ClearMAC, ClearTap)
	// Free ports for the links plugged while it runs (AddLink): q35 plugs a
	// card only into a PCIe port of its own, which libvirt does not keep in
	// reserve. One per index not yet taken, after the root of the bus,
	// which libvirt numbers 0 only when it comes first.
	b.WriteString("    <controller type='pci' index='0' model='pcie-root'/>\n")
	for range HostIndex - len(c.Environments) {
		b.WriteString("    <controller type='pci' model='pcie-root-port'/>\n")
	}
	link(EncryptedMAC, EncryptedTap)
	link(UplinkMAC, Uplink)
	b.WriteString("    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>\n    <memballoon model='none'/>\n  </devices>\n</domain>\n")
	return b.String()
}

// Manager keeps the VM running from its image, gives it the plans of the
// firewall and holds what it applies.
type Manager struct {
	Config Config
	// Virsh drives libvirt, Command runs ip and tc; sysvm.Virsh and the
	// commands of the host by default.
	Virsh   func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	Command func(ctx context.Context, path string, args ...string) error
	// Prepare publishes the account of the VM before each start
	// (sysvm.Create): without it, the VM does not start.
	Prepare func(context.Context, sysvm.Account) error
	// Sysctl writes a setting of the kernel; os.WriteFile by default.
	Sysctl func(path, value string) error
	// SetLink changes the state of a host-side path; setLink by default.
	SetLink func(ctx context.Context, name string, up bool) error
	// Connected is told, without blocking, when the agent of the VM connects:
	// its paths stay closed until a plan is applied again (vpn Wake), now
	// rather than at the next refresh.
	Connected func()

	mu sync.Mutex
	// port is the connection to the agent of the VM, nil while it is not
	// connected; write serialises what is sent on it.
	port  net.Conn
	write sysvm.Writer
	// control serialises path changes, plan changes and connection binding.
	control sysvm.Serial
	changed chan struct{} // state notification; protected by mu
	// until is when the presence plan rests on stops counting for the VM;
	// protected by control.
	until time.Time
	// pathMu protects the state of the host paths, held for a command of the
	// host at a time, never while waiting for the VM. blocked: they are
	// closed; onSite: they may carry a plan that rests on a presence, which
	// Withdraw cuts. presence is the number of the oldest that counts.
	pathMu   sync.Mutex
	blocked  bool
	onSite   bool
	presence atomic.Uint64
	// plan is the latest plan, given again to each start of the VM; applied
	// is the generation the VM applied, failed whether that failed.
	plan    *fwvmv1.Plan
	applied uint64
	failed  bool
	// down: the VM stopped, or did not start; until its agent answers
	// again (DiagnosticState).
	down bool
}

func (m *Manager) sysctl(path, value string) error {
	if m.Sysctl == nil {
		m.Sysctl = func(path, value string) error { return os.WriteFile(path, []byte(value), 0) }
	}
	return m.Sysctl(path, value)
}

func (m *Manager) command(ctx context.Context, path string, args ...string) error {
	// Not kept in m: Withdraw runs beside the other changes.
	if m.Command == nil {
		return command(ctx, path, args...)
	}
	return m.Command(ctx, path, args...)
}

// Links creates the interfaces of the host to the links of the VM and joins
// each to its pair, before the environments and the VPN VM use theirs: the
// host has no address on them, and reads none of their frames. A link
// whose VM does not run leads nowhere. The uplink is routed by the host,
// which masks it toward its cards, unless joined to the network VM
// (Config.UplinkTo).
func (m *Manager) Links(ctx context.Context) (err error) {
	ctx, cancel := context.WithTimeout(ctx, PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	defer func() {
		if err != nil {
			err = errors.Join(err, m.failLocked())
		}
	}()
	// A VM restart must never reopen the previous paths before a new ack.
	if err := m.closeAgain(ctx); err != nil {
		return err
	}
	taps := []string{ClearTap, EncryptedTap, Uplink, HostTap}
	for _, i := range m.Config.Environments {
		taps = append(taps, EnvironmentTap(i))
	}
	if m.Config.Portal {
		taps = append(taps, EnvironmentTap(PortalIndex))
	}
	for _, tap := range taps {
		if err := m.command(ctx, "/usr/sbin/ip", "link", "show", "dev", tap); err != nil {
			if err := m.command(ctx, "/usr/sbin/ip", "tuntap", "add", "dev", tap, "mode", "tap", "user", "0"); err != nil {
				return err
			}
		}
		up := tap != ClearTap && tap != EncryptedTap && tap != Uplink && tap != HostTap
		if err := m.setLink(ctx, tap, up); err != nil {
			return err
		}
	}
	// Joined to the network VM, the uplink is the VM's, which takes the
	// address of its gateway.
	if m.Config.UplinkTo == "" {
		// Joined to a network VM before, the uplink is the computer's again:
		// its redirection toward that VM goes.
		_ = m.command(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", Uplink, "ingress")
		if err := m.command(ctx, "/usr/sbin/ip", "address", "replace", fmt.Sprintf("%s/%d", UplinkHost, LinkBits), "dev", Uplink); err != nil {
			return err
		}
	}
	// Without IPv6 either: the kernel would give them a link-local address
	// once up, and speak on them by itself.
	for _, pair := range m.Config.pairs() {
		taps = append(taps, pair[0])
	}
	for _, tap := range taps {
		if err := sysvm.DisableIPv6(tap, m.sysctl); err != nil {
			return err
		}
	}
	for _, pair := range m.Config.pairs() {
		for _, dev := range pair {
			if err := m.command(ctx, "/usr/sbin/ip", "address", "flush", "dev", dev); err != nil {
				return err
			}
		}
		for _, way := range [][2]string{pair, {pair[1], pair[0]}} {
			// tc does not replace a matchall filter: the join is made anew,
			// and what comes meanwhile, to an interface without address, is
			// dropped.
			_ = m.command(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", way[0], "ingress")
			if err := m.command(ctx, "/usr/sbin/tc", "qdisc", "add", "dev", way[0], "ingress"); err != nil {
				return err
			}
			if err := m.command(ctx, "/usr/sbin/tc", "filter", "add", "dev", way[0], "ingress", "matchall",
				"action", "mirred", "egress", "redirect", "dev", way[1]); err != nil {
				return err
			}
		}
	}
	if m.Config.UplinkTo != "" {
		return m.hostLink(ctx)
	}
	return m.hostUnlink(ctx)
}

// hostLink gives the computer the address of the guest of its environment,
// routes it by the VM, which also answers all its names; the VM not
// running, the computer reaches nothing. Any other address of the link
// goes first: one of a former numbering (13 before the list, envlist)
// would be that of the islet given its index later.
func (m *Manager) hostLink(ctx context.Context) error {
	index := HostIndex
	gateway := gate.Gateway(index)
	for _, args := range [][]string{
		{"/usr/sbin/ip", "-4", "address", "flush", "dev", HostTap},
		{"/usr/sbin/ip", "address", "replace", fmt.Sprintf("%s/%d", gate.Guest(index), LinkBits), "dev", HostTap},
		{"/usr/sbin/ip", "link", "set", "dev", HostTap, "up"},
		{"/usr/sbin/ip", "route", "replace", "default", "via", gateway, "dev", HostTap, "metric", "10"},
		{"/usr/bin/resolvectl", "dns", HostTap, gateway},
		{"/usr/bin/resolvectl", "domain", HostTap, "~."},
	} {
		if err := m.command(ctx, args[0], args[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// hostUnlink takes the computer from the link, down, without address,
// route nor resolver: it goes out by its own cards.
func (m *Manager) hostUnlink(ctx context.Context) error {
	if err := m.command(ctx, "/usr/sbin/ip", "-4", "address", "flush", "dev", HostTap); err != nil {
		return err
	}
	if err := m.setLink(ctx, HostTap, false); err != nil {
		return err
	}
	// Without systemd-resolved, nothing to give back: the link gives no
	// name either.
	if err := m.command(ctx, "/usr/bin/resolvectl", "revert", HostTap); err != nil {
		log.Printf("fwvm: resolvers of the computer: %v", err)
	}
	return nil
}

// send gives plan with what is left of its presence; with control held.
func (m *Manager) send(ctx context.Context, port net.Conn, plan *fwvmv1.Plan) error {
	if plan.Presence != 0 {
		plan = proto.Clone(plan).(*fwvmv1.Plan)
		plan.PresenceMs = uint32(max(time.Until(m.until), 0) / time.Millisecond)
	}
	return m.write.Write(ctx, port, &fwvmv1.HostMessage{Body: &fwvmv1.HostMessage_Plan{Plan: plan}}, MaxPlan)
}

// Applied tells whether the VM runs and applied the latest plan.
func (m *Manager) Applied() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.port != nil && m.plan != nil && m.applied == m.plan.Generation && !m.failed
}

// Run keeps the VM running until ctx ends, then destroys it. Each start
// begins again from the image, closed until it applies the latest plan.
func (m *Manager) Run(ctx context.Context) {
	if m.Virsh == nil {
		m.Virsh = sysvm.Virsh
	}
	defer func() {
		if err := m.isolate(); err != nil {
			log.Printf("fwvm: isolation: %v", err)
		}
		stop, cancel := context.WithTimeout(context.Background(), CutTime)
		defer cancel()
		_, _ = m.Virsh(stop, nil, "destroy", m.Config.Name)
	}()
	var restarts sysvm.Restarts
	for ctx.Err() == nil {
		started := time.Now()
		if err := m.start(ctx); err != nil {
			if ctx.Err() == nil {
				log.Printf("fwvm: start: %v", err)
			}
		} else if err := m.follow(ctx); err != nil && ctx.Err() == nil {
			log.Printf("fwvm: %v; starting again", err)
		}
		m.mu.Lock()
		m.port, m.applied, m.failed = nil, 0, false
		m.down = ctx.Err() == nil
		m.notifyLocked()
		m.mu.Unlock()
		if err := m.isolate(); err != nil {
			log.Printf("fwvm: isolation: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(restarts.After(started)):
		}
	}
}

func (m *Manager) start(ctx context.Context) error {
	if err := sysvm.VerifyImage(m.Config.Kernel, m.Config.Initramfs); err != nil {
		return err
	}
	if err := m.Links(ctx); err != nil {
		return err
	}
	if err := sysvm.Publish(ctx, m.Prepare, sysvm.FirewallAccount); err != nil {
		return err
	}
	// Its own time: on a slow or busy computer, what comes before would leave
	// too little, at each try. Not longer, Block waits for this lock.
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	_, _ = m.Virsh(ctx, nil, "destroy", m.Config.Name)
	err = sysvm.CreateAs(ctx, m.Virsh, sysvm.FirewallAccount, DomainXML(m.Config))
	// libvirt/QEMU may have touched link state at creation. No plan has
	// been sent to this fresh VM yet; reassert quarantine before binding it.
	// In a time of its own, the start having perhaps used up its.
	cut, stop := context.WithTimeout(context.WithoutCancel(parent), CutTime)
	defer stop()
	return errors.Join(err, m.closeAgain(cut))
}

// follow connects to the port of the running VM, gives it the latest plan
// and reads its state until the connection fails, the VM falls silent or
// ctx ends.
func (m *Manager) follow(ctx context.Context) error {
	definition, err := m.Virsh(ctx, nil, "dumpxml", m.Config.Name)
	if err != nil {
		return err
	}
	path, err := sysvm.ChannelPath(definition, Port)
	if err != nil {
		return err
	}
	var conn net.Conn
	for deadline := time.Now().Add(silence); ; {
		if conn, err = (&net.Dialer{Timeout: sysvm.WriteTime}).DialContext(ctx, "unix", path); err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	read := func(msg *fwvmv1.VmMessage) error {
		_ = conn.SetReadDeadline(time.Now().Add(silence))
		return frame.Read(conn, msg, MaxFrame, nil)
	}
	var hello fwvmv1.VmMessage
	if err := read(&hello); err != nil {
		return err
	}
	if hello.GetHello() == nil {
		return errors.New("no hello")
	}
	if !vpnvm.ValidKernel(hello.GetHello().Kernel) {
		return errors.New("hello: kernel release")
	}
	log.Printf("fwvm: agent started on kernel %s", hello.GetHello().Kernel)
	if err := m.bind(ctx, conn); err != nil {
		return err
	}
	if m.Connected != nil {
		m.Connected()
	}
	for {
		var msg fwvmv1.VmMessage
		if err := read(&msg); err != nil {
			return err
		}
		status := msg.GetStatus()
		if status == nil {
			return errors.New("unexpected message")
		}
		if err := m.record(conn, status); err != nil {
			return err
		}
	}
}

// command runs a command of the host.
func command(ctx context.Context, path string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, path, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", path, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// interfaceXML is the libvirt definition of the link of index i, as in
// DomainXML, for plugging it into the running VM.
func interfaceXML(i int) string {
	return fmt.Sprintf("<interface type='ethernet'><mac address='%s'/><target dev='%s' managed='no'/><model type='virtio'/></interface>\n", EnvironmentMAC(i), EnvironmentTap(i))
}

// AddLink gives the VM the link of the environment of index i, while it
// runs (ARCHITECTURE.md 12.10): its interface on the host, joined to the
// tap of the environment (gate.Tap, created by the caller first), then
// plugged into the VM, which serves it at the first plan naming it. The
// next starts of the VM have it from the start. A VM that does not run
// gets it at its start.
func (m *Manager) AddLink(ctx context.Context, i int) error {
	if i < 0 || i >= HostIndex {
		return fmt.Errorf("link %d out of bounds", i)
	}
	ctx, cancel := context.WithTimeout(ctx, PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if slices.Contains(m.Config.Environments, i) {
		return nil
	}
	tap := EnvironmentTap(i)
	if err := m.command(ctx, "/usr/sbin/ip", "link", "show", "dev", tap); err != nil {
		if err := m.command(ctx, "/usr/sbin/ip", "tuntap", "add", "dev", tap, "mode", "tap", "user", "0"); err != nil {
			return err
		}
	}
	pair := [2]string{gate.Tap(i), tap}
	for _, dev := range pair {
		if err := sysvm.DisableIPv6(dev, m.sysctl); err != nil {
			return err
		}
		if err := m.command(ctx, "/usr/sbin/ip", "address", "flush", "dev", dev); err != nil {
			return err
		}
	}
	if err := m.join(ctx, pair); err != nil {
		return err
	}
	if err := m.setLink(ctx, tap, true); err != nil {
		return err
	}
	m.Config.Environments = append(m.Config.Environments, i)
	slices.Sort(m.Config.Environments)
	// Running, it is plugged now; otherwise its next start has it.
	if _, err := m.virsh(ctx, []byte(interfaceXML(i)), "attach-device", m.Config.Name, "/dev/stdin", "--live"); err != nil {
		if inactive, check := sysvm.Inactive(ctx, m.virsh, m.Config.Name); !inactive {
			m.Config.Environments = slices.DeleteFunc(m.Config.Environments, func(j int) bool { return j == i })
			return fmt.Errorf("plugging link %d: %w", i, errors.Join(err, check))
		}
	}
	return nil
}

// RemoveLink takes the link of index i from the VM, after a plan that no
// longer names it (the VM no longer serves it): unplugged, unjoined, its
// interface on the host removed.
func (m *Manager) RemoveLink(ctx context.Context, i int) error {
	ctx, cancel := context.WithTimeout(ctx, PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if !slices.Contains(m.Config.Environments, i) {
		return nil
	}
	if _, err := m.virsh(ctx, []byte(interfaceXML(i)), "detach-device", m.Config.Name, "/dev/stdin", "--live"); err != nil {
		if inactive, check := sysvm.Inactive(ctx, m.virsh, m.Config.Name); !inactive {
			return fmt.Errorf("unplugging link %d: %w", i, errors.Join(err, check))
		}
	}
	m.Config.Environments = slices.DeleteFunc(m.Config.Environments, func(j int) bool { return j == i })
	_ = m.command(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", gate.Tap(i), "ingress")
	return m.command(ctx, "/usr/sbin/ip", "link", "delete", "dev", EnvironmentTap(i))
}

// join joins the two interfaces of pair, the frames of each going out by
// the other.
func (m *Manager) join(ctx context.Context, pair [2]string) error {
	for _, way := range [][2]string{pair, {pair[1], pair[0]}} {
		_ = m.command(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", way[0], "ingress")
		if err := m.command(ctx, "/usr/sbin/tc", "qdisc", "add", "dev", way[0], "ingress"); err != nil {
			return err
		}
		if err := m.command(ctx, "/usr/sbin/tc", "filter", "add", "dev", way[0], "ingress", "matchall",
			"action", "mirred", "egress", "redirect", "dev", way[1]); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) virsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if m.Virsh == nil {
		return sysvm.Virsh(ctx, stdin, args...)
	}
	return m.Virsh(ctx, stdin, args...)
}
