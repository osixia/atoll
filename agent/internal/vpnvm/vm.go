package vpnvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/probesign"
)

// The interfaces of the host to the two links of the VM.
const (
	ClearTap     = "at-vpnc"
	EncryptedTap = "at-vpne"
)

// The VM sends the state of its tunnels at least every 2 s: silent for
// silence, it is started again, its starts spaced out while it keeps
// failing (sysvm.Restarts).
const silence = 15 * time.Second

// Linger is how long the VM keeps running once no tunnel needs it: an islet
// closed then opened again does not wait for a new start (ARCHITECTURE.md
// 11.6.3, started on demand).
const Linger = 2 * time.Minute

// Config describes the VM.
type Config struct {
	// Name of the libvirt domain.
	Name string
	// Kernel and Initramfs are the image (scripts/build-vpnvm.sh).
	Kernel, Initramfs string
	// Console receives the serial console of the VM.
	Console   string
	MemoryMiB int
}

// DomainXML is the libvirt definition of the VM: the kernel loaded directly,
// no disk, no display, the port to osixia-atoll-agent, whose socket libvirt places
// itself, the randomness of the host, and its two links, on interfaces of
// the host that osixia-atoll-agent creates. It is destroyed, never rebooted:
// osixia-atoll-agent starts it again from its image.
// Without a USB controller, which libvirt adds unless told.
func DomainXML(c Config) string {
	return fmt.Sprintf(`<domain type='kvm'>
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
    <interface type='ethernet'><mac address='%s'/><target dev='%s' managed='no'/><model type='virtio'/></interface>
    <interface type='ethernet'><mac address='%s'/><target dev='%s' managed='no'/><model type='virtio'/></interface>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
    <memballoon model='none'/>
  </devices>
</domain>
`, sysvm.Escape(c.Name), c.MemoryMiB, sysvm.Escape(c.Kernel), sysvm.Escape(c.Initramfs), sysvm.KernelArgs, sysvm.ClockXML, sysvm.VPNAccount.Seclabel(), Port, sysvm.Escape(c.Console),
		ClearMAC, ClearTap, EncryptedMAC, EncryptedTap)
}

// Manager keeps the VM running from its image, gives it the tunnels and
// holds their state.
type Manager struct {
	Config Config
	// Virsh drives libvirt, IP the interfaces of the host; sysvm.Virsh and
	// the ip command by default.
	Virsh func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	IP    func(ctx context.Context, args ...string) error
	// Prepare publishes the account of the VM before each start
	// (sysvm.Create): without it, the VM does not start.
	Prepare func(context.Context, sysvm.Account) error
	// Joined, when the firewall VM holds the other end of the links, leaves
	// the interfaces of the host without address (package fwvm).
	Joined bool
	// Changed is told, without blocking, m.mu perhaps held, when the agent of the
	// VM connects, or the state of the tunnels it sends changes (a
	// handshake, a probe): the service reads it now (vpn Wake), rather than
	// at the next refresh.
	Changed func()
	// Linger overrides the package Linger, for the tests.
	Linger time.Duration

	mu sync.Mutex
	// wake tells Run that the need of the VM may have changed: a first
	// tunnel, the last one gone, Hold. holdUntil keeps it running without a
	// tunnel; idle: stopped since nothing needs it.
	wake      chan struct{}
	holdUntil time.Time
	idle      bool
	// down: the VM stopped, or did not start, while needed; until its
	// agent answers again (DiagnosticState).
	down bool
	// port is the connection to the agent of the VM, nil while it is not
	// connected; write serialises what is sent on it.
	port    net.Conn
	write   sysvm.Writer
	control sysvm.Serial
	changed chan struct{}
	applied uint64
	failed  bool
	// config is the latest configuration of the tunnels, given again to each
	// start of the VM, and handshakes the state the VM sent of them.
	config     *vpnvmv1.Config
	handshakes map[string]int64
	// failures are why the tunnels of IKEv2 are down, as the VM says.
	failures map[string]vpnvmv1.TunnelFailure
	probes   map[string]vpnvmv1.Probe
	// keys are the keys of the servers of the reachable https probes;
	// answers, the latest answer of each signed probe.
	keys    map[string][]byte
	answers map[string]Answer
	// addresses are those the probes reached, as the VM says.
	addresses map[string]string
}

// Answer is what the VM says the signed probe of a tunnel answered to
// Challenge, empty when it did not answer, and when osixia-atoll-agent learned it.
type Answer struct {
	Challenge, Body []byte
	At              time.Time
}

// Configure gives the tunnels of c to the VM, now if it runs, at its start
// otherwise.
func (m *Manager) send(ctx context.Context, port net.Conn, c *vpnvmv1.Config) error {
	return m.sendMessage(ctx, port, &vpnvmv1.HostMessage{Body: &vpnvmv1.HostMessage_Config{Config: c}})
}

func (m *Manager) sendMessage(ctx context.Context, port net.Conn, msg *vpnvmv1.HostMessage) error {
	return m.write.Write(ctx, port, msg, MaxFrame)
}

// Challenge asks the signed probe of the tunnel id at once with challenge;
// nothing while the VM does not run.
func (m *Manager) Challenge(ctx context.Context, id string, challenge []byte) error {
	m.mu.Lock()
	port := m.port
	m.mu.Unlock()
	if port == nil {
		return errors.New("the VPN VM does not run")
	}
	return m.sendMessage(ctx, port, &vpnvmv1.HostMessage{Body: &vpnvmv1.HostMessage_Challenge{Challenge: &vpnvmv1.Challenge{Tunnel: id, Value: challenge}}})
}

// ProbeAddress is the IPv4 address the probe of the tunnel id reached at its
// latest answer, as the VM resolved it through the tunnel; empty without
// one.
func (m *Manager) ProbeAddress(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addresses[id]
}

// SignedAnswer is the latest answer of the signed probe of the tunnel id.
func (m *Manager) SignedAnswer(id string) Answer {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.answers[id]
}

// Handshake is the time of the latest handshake of the tunnel id, in Unix
// seconds, 0 before the first or while the VM does not run.
func (m *Manager) Handshake(id string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.handshakes[id]
}

// Failure is why the tunnel id of IKEv2 is down, as the VM says it;
// unspecified when it does not say, or while it does not run.
func (m *Manager) Failure(id string) vpnvmv1.TunnelFailure {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failures[id]
}

// Probe is the latest result of the probe of the tunnel id, unspecified
// without a probe, before its first answer or while the VM does not run.
func (m *Manager) Probe(id string) vpnvmv1.Probe {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.probes[id]
}

// ProbeKey is the SHA-256 of the public key of the server of the probe of
// the tunnel id at its latest answer, through the tunnel; nil without a
// reachable https probe. The VM says it: it proves nothing by itself.
func (m *Manager) ProbeKey(id string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.keys[id]
}

// Run keeps the VM running while a tunnel needs it, until ctx ends, then
// destroys it. Without a tunnel, it does not start, or stops Linger after the
// last one: its links stay, leading nowhere, and nothing goes to them. Each
// start begins again from the image: a VM that stops or falls silent is
// destroyed and started anew, and its tunnels count as down meanwhile.
func (m *Manager) Run(ctx context.Context) {
	if m.Virsh == nil {
		m.Virsh = sysvm.Virsh
	}
	defer m.Virsh(context.WithoutCancel(ctx), nil, "destroy", m.Config.Name)
	var restarts sysvm.Restarts
	for ctx.Err() == nil {
		if !m.awaitNeed(ctx) {
			return
		}
		started := time.Now()
		run, stop := context.WithCancel(ctx)
		var watcher sync.WaitGroup
		watcher.Go(func() { m.stopUnneeded(run, stop) })
		if err := m.start(run); err != nil {
			if run.Err() == nil {
				log.Printf("vpnvm: start: %v", err)
			}
		} else if err := m.follow(run); err != nil && run.Err() == nil {
			log.Printf("vpnvm: %v; starting again", err)
		}
		unneeded := run.Err() != nil && ctx.Err() == nil
		stop()
		watcher.Wait() // Leave the next demand for awaitNeed.
		m.mu.Lock()
		m.port, m.handshakes, m.failures, m.probes, m.keys, m.answers, m.addresses = nil, nil, nil, nil, nil, nil, nil
		m.applied, m.failed = 0, false
		m.down = !unneeded && ctx.Err() == nil
		m.notifyLocked()
		m.mu.Unlock()
		if unneeded {
			restarts.Reset()
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(restarts.After(started)):
		}
	}
}

// Hold keeps the VM running for d at least, even without a tunnel: a VM
// given the tunnels shows that it starts (holders).
func (m *Manager) Hold(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if until := time.Now().Add(d); until.After(m.holdUntil) {
		m.holdUntil = until
	}
	m.signalLocked()
}

func (m *Manager) linger() time.Duration {
	if m.Linger > 0 {
		return m.Linger
	}
	return Linger
}

func tunnels(c *vpnvmv1.Config) int {
	if c == nil {
		return 0
	}
	return len(c.Tunnels)
}

// neededLocked tells whether the VM must run now; and, needed only by Hold,
// until when.
func (m *Manager) neededLocked(now time.Time) (needed bool, until time.Time) {
	if tunnels(m.config) > 0 {
		return true, time.Time{}
	}
	if now.Before(m.holdUntil) {
		return true, m.holdUntil
	}
	return false, time.Time{}
}

func (m *Manager) wakeLocked() chan struct{} {
	if m.wake == nil {
		m.wake = make(chan struct{}, 1)
	}
	return m.wake
}

func (m *Manager) signalLocked() {
	select {
	case m.wakeLocked() <- struct{}{}:
	default:
	}
}

// awaitNeed reports idle only after libvirt confirms the VM is gone.
// A new demand interrupts even the backoff after a failed stop.
func (m *Manager) awaitNeed(ctx context.Context) bool {
	m.mu.Lock()
	wake := m.wakeLocked()
	m.mu.Unlock()
	return sysvm.AwaitNeed(ctx, m.Virsh, m.Config.Name, wake, func(stopped bool) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		needed, _ := m.neededLocked(time.Now())
		m.idle = stopped && !needed
		if m.idle {
			m.down = false
		}
		return needed
	})
}

// stopUnneeded ends run, the VM running, once nothing needs it any more.
func (m *Manager) stopUnneeded(run context.Context, stop context.CancelFunc) {
	for {
		m.mu.Lock()
		needed, until := m.neededLocked(time.Now())
		wake := m.wakeLocked()
		m.mu.Unlock()
		if !needed {
			stop()
			return
		}
		var held <-chan time.Time
		if !until.IsZero() {
			held = time.After(time.Until(until))
		}
		select {
		case <-run.Done():
			return
		case <-wake:
		case <-held:
		}
	}
}

// Links creates the interfaces of the host to the two links of the VM,
// before osixia-atoll-agent routes to them; they stay while the VM starts again.
func (m *Manager) Links(ctx context.Context) error {
	if m.IP == nil {
		m.IP = ip
	}
	for _, link := range []struct{ tap, address string }{{ClearTap, ClearHost}, {EncryptedTap, EncryptedHost}} {
		if err := m.IP(ctx, "link", "show", "dev", link.tap); err != nil {
			if err := m.IP(ctx, "tuntap", "add", "dev", link.tap, "mode", "tap", "user", "0"); err != nil {
				return err
			}
		}
		if !m.Joined {
			// Joined to the firewall VM before, the link is the host's again.
			_ = exec.CommandContext(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", link.tap, "ingress").Run()
			if err := m.IP(ctx, "address", "replace", fmt.Sprintf("%s/%d", link.address, LinkBits), "dev", link.tap); err != nil {
				return err
			}
			// On the clear side, the addresses the host asks the DNS of each
			// tunnel from (DNSSources).
			for slot := range MaxTunnels {
				if link.tap == ClearTap {
					if err := m.IP(ctx, "address", "replace", DNSSource(slot)+"/32", "dev", link.tap); err != nil {
						return err
					}
				}
			}
		}
		if err := m.IP(ctx, "link", "set", "dev", link.tap, "up"); err != nil {
			return err
		}
	}
	return nil
}

// start creates the VM from its configuration, after destroying a previous
// one. The domain is transient: libvirt forgets it once the VM stops.
func (m *Manager) start(ctx context.Context) error {
	if err := sysvm.VerifyImage(m.Config.Kernel, m.Config.Initramfs); err != nil {
		return err
	}
	if err := m.Links(ctx); err != nil {
		return err
	}
	_, _ = m.Virsh(ctx, nil, "destroy", m.Config.Name)
	return sysvm.Create(ctx, m.Virsh, m.Prepare, sysvm.VPNAccount, DomainXML(m.Config))
}

// follow connects to the port of the running VM, gives it the tunnels and
// reads their state until the connection fails, the VM falls silent or ctx
// ends.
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
	read := func(msg *vpnvmv1.VmMessage) error {
		_ = conn.SetReadDeadline(time.Now().Add(silence))
		return frame.Read(conn, msg, MaxFrame, nil)
	}
	var hello vpnvmv1.VmMessage
	if err := read(&hello); err != nil {
		return err
	}
	if hello.GetHello() == nil {
		return errors.New("no hello")
	}
	if !ValidKernel(hello.GetHello().Kernel) {
		return errors.New("hello: kernel release")
	}
	log.Printf("vpnvm: agent started on kernel %s", hello.GetHello().Kernel)
	if err := m.bind(ctx, conn); err != nil {
		return err
	}
	if m.Changed != nil {
		m.Changed()
	}
	for {
		var msg vpnvmv1.VmMessage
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

// state keeps the state the VM sent of the tunnels of the latest
// configuration; a state that names another tunnel, or a time to come, is
// refused, and the VM started again.
func (m *Manager) state(s *vpnvmv1.Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stateLocked(s)
}

func (m *Manager) stateLocked(s *vpnvmv1.Status) error {
	if len(s.Tunnels) > MaxTunnels {
		return errors.New("too many tunnels")
	}
	known := map[string]bool{}
	ike := map[string]bool{}
	if m.config != nil {
		for _, t := range m.config.Tunnels {
			known[t.Id] = true
			ike[t.Id] = t.Kind == vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2
		}
	}
	failures := map[string]vpnvmv1.TunnelFailure{}
	handshakes := map[string]int64{}
	probes := map[string]vpnvmv1.Probe{}
	keys := map[string][]byte{}
	answers := map[string]Answer{}
	addresses := map[string]string{}
	now := time.Now()
	limit := time.Now().Add(time.Hour).Unix()
	for _, t := range s.Tunnels {
		// The VM may answer an earlier configuration: a tunnel it no longer
		// has is ignored, not trusted.
		if !ValidID(t.Id) || t.LatestHandshake < 0 || t.LatestHandshake > limit || t.Probe < vpnvmv1.Probe_PROBE_UNSPECIFIED || t.Probe > vpnvmv1.Probe_PROBE_UNREACHABLE ||
			!validFailure(t.Failure) ||
			len(t.ProbeKey) != 0 && (len(t.ProbeKey) != sha256.Size || t.Probe != vpnvmv1.Probe_PROBE_REACHABLE) ||
			len(t.Challenge) != 0 && len(t.Challenge) != probesign.ChallengeSize || len(t.Answer) > probesign.MaxAnswer || len(t.Challenge) == 0 && len(t.Answer) != 0 || !validAddress(t.ProbeAddress) {
			return fmt.Errorf("invalid state of tunnel %q", t.Id)
		}
		if known[t.Id] {
			handshakes[t.Id] = t.LatestHandshake
			// Of IKEv2 only, and only shown: it decides nothing.
			if ike[t.Id] && t.Failure != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED {
				failures[t.Id] = t.Failure
			}
			probes[t.Id] = t.Probe
			if len(t.ProbeKey) > 0 {
				keys[t.Id] = t.ProbeKey
			}
			if t.ProbeAddress != "" {
				addresses[t.Id] = t.ProbeAddress
			}
			// The answer is dated by its first state: the VM, sending it
			// again, does not make it younger.
			if len(t.Challenge) > 0 {
				a := Answer{Challenge: t.Challenge, Body: t.Answer, At: now}
				if old, ok := m.answers[t.Id]; ok && bytes.Equal(old.Challenge, t.Challenge) {
					a = old
				}
				answers[t.Id] = a
			}
		}
	}
	m.handshakes, m.failures, m.probes, m.keys, m.answers, m.addresses = handshakes, failures, probes, keys, answers, addresses
	return nil
}

// validAddress tells whether s is empty or an IPv4 address.
func validAddress(s string) bool {
	if s == "" {
		return true
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && a.String() == s
}

// ip runs the ip command of the host.
func ip(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/ip", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// validFailure tells whether f is a failure of vpnvm.proto.
func validFailure(f vpnvmv1.TunnelFailure) bool {
	_, ok := vpnvmv1.TunnelFailure_name[int32(f)]
	return ok
}
