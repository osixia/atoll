package netvm

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/publicname"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
)

// FirewallTap is the interface of the host to the link of the VM that tc
// joins to the uplink of the firewall VM (fwvm.Config.UplinkTo), without
// address: the computer itself goes out behind the firewall VM.
const FirewallTap = "at-nvf"

// The VM sends its state at least every 2 s: silent for silence, it is
// started again, its starts spaced out while it keeps failing
// (sysvm.Restarts). A command waits for its result commandTime at most, a
// connection to a network its 45 s.
const (
	silence     = 15 * time.Second
	commandTime = 60 * time.Second
)

// Config describes the VM.
type Config struct {
	// Name of the libvirt domain.
	Name string
	// Kernel and Initramfs are the image (scripts/build-netvm.sh).
	Kernel, Initramfs string
	// Console receives the serial console of the VM.
	Console   string
	MemoryMiB int
	// Cards are the network cards of the host the VM drives, through VFIO:
	// the host no longer sees them.
	Cards []sysvm.PCI
	// Store keeps the connections and their secrets, root's alone.
	Store string
	// Relayed are the cards of the host relayed to the VM, their IOMMU group
	// not given whole (relay.go).
	Relayed []Relay
	// Rules are those of the policy when the VM is described; SetRules
	// changes them while it runs.
	Rules Rules
	// USB: the VM takes the network adapters of the USB VM (USBSockets), less
	// protected as the relayed cards are.
	USB bool
	// Lent are the cards of the devices lent to the computer when the VM
	// starts (lent.go); osixia-atoll-agent adds and removes them while it runs.
	Lent []LentCard
}

// DomainXML is the libvirt definition of the VM: the kernel loaded directly,
// no disk, no display, the port to osixia-atoll-agent, whose socket libvirt places
// itself, the randomness of the host, its two links, on interfaces of the
// host that osixia-atoll-agent creates, and the cards. It is destroyed, never
// rebooted: osixia-atoll-agent starts it again from its image.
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
    <controller type='virtio-serial'/>
    <channel type='unix'>
      <source mode='bind'/>
      <target type='virtio' name='%s'/>
    </channel>
    <serial type='pty'><log file='%s' append='off'/></serial>
`, sysvm.Escape(c.Name), c.MemoryMiB, sysvm.Escape(c.Kernel), sysvm.Escape(c.Initramfs), sysvm.NetworkKernelArgs, sysvm.ClockXML, sysvm.NetworkAccount.DeviceSeclabel(), Port, sysvm.Escape(c.Console))
	fmt.Fprintf(&b, "    <interface type='ethernet'><mac address='%s'/><target dev='%s' managed='no'/><model type='virtio'/></interface>\n", FirewallMAC, FirewallTap)
	// A relayed card starts unplugged in the VM: its link, always up for
	// the VM, takes the cable of the card once read (followCables).
	for i, r := range c.Relayed {
		fmt.Fprintf(&b, "    <interface type='ethernet'><mac address='%s'/><target dev='%s' managed='no'/><model type='virtio'/><link state='down'/></interface>\n", sysvm.Escape(r.MAC), RelayTap(i))
	}
	for _, l := range c.Lent {
		b.WriteString("    " + lentInterface(l, false))
	}
	for _, p := range c.Cards {
		fmt.Fprintf(&b, "    %s\n", p.Hostdev())
	}
	if c.USB {
		b.WriteString("    <controller type='usb' model='qemu-xhci'/>\n")
		for _, socket := range USBSockets() {
			fmt.Fprintf(&b, "    <redirdev bus='usb' type='unix'><source mode='bind' path='%s'/></redirdev>\n", sysvm.Escape(socket))
		}
	}
	b.WriteString("    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>\n    <memballoon model='none'/>\n  </devices>\n</domain>\n")
	return b.String()
}

// USBSockets are where the QEMU of the VM listens for network adapters: as many
// as a dock and an adapter, in a directory of libvirt, that the session does
// not reach.
func USBSockets() []string {
	return []string{"/run/libvirt/qemu/channel/osixia-atoll-network-usb0.sock", "/run/libvirt/qemu/channel/osixia-atoll-network-usb1.sock"}
}

// Manager keeps the VM running from its image, gives it the connections it
// keeps, and holds the state the VM reports.
type Manager struct {
	// Only accessed at the end of Loop and after it has returned.
	returned bool
	// Changed tells that the state of the VM changed. It must not take
	// the lock of the manager.
	Changed func()
	// Client is the certificate of the computer for the enterprise networks
	// that ask for one (sign.go), nil without: they are then not joined.
	Client ClientCertificate
	// personal is the space of the person open, where their Wi-Fi networks
	// are (ARCHITECTURE.md 2.1, personal.go); nil before it opens.
	personal personaldir.Files
	// configSent is when the last configuration left for the VM.
	configSent time.Time
	Config     Config
	// Virsh drives libvirt, Command runs ip and resolvectl; sysvm.Virsh and
	// the commands of the host by default.
	Virsh   func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	Command func(ctx context.Context, path string, args ...string) error
	// Prepare publishes the account of the VM before each start
	// (sysvm.Create): without it, the VM does not start.
	Prepare func(context.Context, sysvm.Account) error
	// Sysctl writes a setting of the kernel; os.WriteFile by default.
	Sysctl func(path, value string) error
	// NetworkChanged is told, if set, when the network the computer is on
	// changes (uplink): another way (Medium), the plan of the firewall
	// following at once, another network, address, gateway or resolvers, or
	// a network that lets it out again, the tunnels trying again at once.
	NetworkChanged func()
	// InternetRestored reports a transition to full connectivity on a
	// validated uplink, before Changed wakes the interface.
	InternetRestored func()
	// USBReady allows USB relays once the VM has applied its configuration.
	// Serialize callbacks separately: USB may call back into this manager.
	USBReady func(bool)
	usbMu    sync.Mutex
	usbReady bool
	// WriteFile writes a file of the host, readable by all; os.WriteFile by
	// default.
	WriteFile func(path string, data []byte) error
	// Cable tells whether a cable is plugged in a card of the host, and
	// LinkEvents tells each change of the cards of the host (cable.go);
	// sysfs and netlink by default.
	Cable      func(card string) bool
	LinkEvents func(ctx context.Context) (<-chan struct{}, error)

	mu sync.Mutex
	// port is the connection to the agent of the VM, nil while it is not
	// connected; write serialises what is sent on it.
	port  net.Conn
	write sysvm.Writer
	// down: the VM stopped, or did not start; until its agent answers
	// again (DiagnosticState).
	down bool
	// config is what the VM is given, its generation increased at each
	// change; loaded whether the store was read.
	config      *netvmv1.Config
	mediumFloor uint64
	mediumCarry bool
	loaded      bool
	// status is the latest state of the VM, nil while it does not run.
	status *netvmv1.Status
	// namesOf is the network the names the host keeps were asked on.
	namesOf string
	// refused are the connections the network refused when asked to join,
	// until joined again.
	refused map[string]bool
	// joining are the connections being joined, from the request of the
	// person to the answer of the VM.
	joining map[string]bool
	// joins follows them in the background, for the tests to wait for them.
	joins sync.WaitGroup
	// trying are the connections given with a password being tried, by
	// identifier, with their former version, nil for a new network: the
	// store keeps the former until the network accepts, and gets it back
	// if it refuses (kept).
	trying map[string]*netvmv1.Connection
	// refusedName are the networks, by name, that refused a password tried
	// for them, shown refused even no longer saved.
	refusedName map[string]bool
	// failedName are those a sign-in failed on for another reason: the person
	// asked, and is told.
	failedName map[string]bool
	// noAddress are the networks, by name, that accepted the sign-in but
	// gave no address the last time: the interface asks for a fixed one.
	noAddress map[string]bool
	// unaddressed are the plugged cards still without an address, by MAC
	// address, since when (waitAddress).
	unaddressed map[string]time.Time
	// The commands waiting for their result, by identifier.
	commands map[uint64]chan netvmv1.Failure
	next     uint64
	// ruled are the rules SetRules gave, nil before: those of Config.
	ruled atomic.Pointer[Rules]
	// cardsOff are the cards the VM reports that it was last told off
	// (offCards).
	cardsOff []string
	// cards are the Ethernet cards the VM last reported, by MAC address,
	// kept while it starts again; givenCards, those it was last given its
	// addresses for (keepAddresses).
	cards, givenCards []string
	// lent are the cards of the devices lent to the computer, relayed while
	// they last (lent.go).
	lent []LentCard
	// markKey keys the marks given to the VM instead of the secrets
	// (sent), drawn once per run of osixia-atoll-agent and never given.
	markKey []byte
	// inRange are the networks, by name, the latest state of the VM lists;
	// plugged, the Ethernet cards it says a cable is in, by MAC address.
	inRange map[string]bool
	plugged map[string]bool
	// secrets limits the secrets the VM gets (secret.go).
	secrets secretBudget
	// signs limits the signatures the VM gets (sign.go), signRefused when a
	// refusal was last written; activeID is the Wi-Fi connection it says it
	// joins or uses, asked the cards whose network asked to sign in, by MAC
	// address; givenCertificate and givenAsked, the certificate of the
	// computer and those cards as it was last given.
	signs            signBudget
	signRefused      time.Time
	activeID         string
	asked            map[string]bool
	givenCertificate []byte
	givenAsked       []string
}

func (m *Manager) sysctl(path, value string) error {
	if m.Sysctl == nil {
		m.Sysctl = func(path, value string) error { return os.WriteFile(path, []byte(value), 0) }
	}
	return m.Sysctl(path, value)
}

func (m *Manager) writeFile(path string, data []byte) error {
	if m.WriteFile == nil {
		m.WriteFile = func(path string, data []byte) error {
			// Readable by all whatever the UMask of the agent.
			if err := os.WriteFile(path, data, 0o644); err != nil {
				return err
			}
			return os.Chmod(path, 0o644)
		}
	}
	return m.WriteFile(path, data)
}

func (m *Manager) command(ctx context.Context, path string, args ...string) error {
	if m.Command == nil {
		m.Command = command
	}
	return m.Command(ctx, path, args...)
}

// Links creates the interface of the host to the link of the VM, before
// the firewall VM joins its uplink to it; the relayed cards are joined to
// theirs (relay.go). Without IPv6, which the VM does not carry.
func (m *Manager) Links(ctx context.Context) error {
	if err := m.command(ctx, "/usr/sbin/ip", "link", "show", "dev", FirewallTap); err != nil {
		if err := m.command(ctx, "/usr/sbin/ip", "tuntap", "add", "dev", FirewallTap, "mode", "tap", "user", "0"); err != nil {
			return err
		}
	}
	if err := sysvm.DisableIPv6(FirewallTap, m.sysctl); err != nil {
		return err
	}
	if err := m.command(ctx, "/usr/sbin/ip", "link", "set", "dev", FirewallTap, "up"); err != nil {
		return err
	}
	if err := m.command(ctx, "/usr/sbin/ip", "address", "flush", "dev", FirewallTap); err != nil {
		return err
	}
	if err := m.relayLinks(ctx); err != nil {
		return err
	}
	// The cards of the devices lent, whose links the VM gets at its start.
	return m.relayLent(ctx)
}

// RemoveLinks removes the interfaces of the host to the links of the VM
// once the VM stops for good or at a start without it: libvirt gives the
// cards back to the host, and the relayed cards go back to it. command runs the commands of the host if nil.
func RemoveLinks(ctx context.Context, run func(ctx context.Context, path string, args ...string) error) error {
	var failures error
	if run == nil {
		run = command
	}
	failures = unrelay(ctx, run)
	taps := []string{FirewallTap}
	relays, _ := filepath.Glob("/sys/class/net/at-nvr*")
	for _, r := range relays {
		taps = append(taps, filepath.Base(r))
	}
	for _, tap := range taps {
		if run(ctx, "/usr/sbin/ip", "link", "show", "dev", tap) == nil {
			if err := run(ctx, "/usr/sbin/ip", "link", "delete", "dev", tap); err != nil {
				log.Printf("netvm: %v", err)
				failures = errors.Join(failures, err)
			}
		}
	}
	return failures
}

// load reads the connections of the store once; a store that cannot be
// read leaves none, the computer joining no network until one is given
// again. The caller holds m.mu.
func (m *Manager) load() {
	if m.loaded {
		return
	}
	m.loaded = true
	m.config = &netvmv1.Config{Generation: 1, WifiEnabled: true}
	stored, err := readStore(m.Config.Store)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// The networks the host knew before its cards went to the VM.
		if imported := importHost(hostConnections...); len(imported) > 0 {
			m.config.Connections = imported
			log.Printf("netvm: %d Wi-Fi network(s) of the host taken over", len(imported))
			if err := m.store(m.config); err != nil {
				log.Printf("netvm: store: %v", err)
			}
		}
	case err != nil:
		log.Printf("netvm: store: %v; no network known", err)
	default:
		// The networks of the computer alone: those of the person come
		// with their space (Reload).
		m.config, _ = splitConfig(stored)
		m.config.Generation = 1
	}
	if m.personal == nil {
		m.personal = openPersonal(m.Config.Store)
	}
	if m.personal != nil {
		generation := m.config.Generation
		m.config = mergeConfig(m.config, readPersonal(m.personal))
		m.config.Generation = generation
	} else {
		m.config = mergeConfig(m.config, nil)
		m.config.Generation = 1
	}
	if m.personal != nil && organize(m.config, m.rules()) {
		if err := m.store(m.config); err != nil {
			log.Printf("netvm: store: %v", err)
		}
	}
}

// change applies edit to the configuration, keeps it, and gives it to the
// VM under a new generation.
func (m *Manager) change(edit func(c *netvmv1.Config) error) error {
	m.mu.Lock()
	m.load()
	c := proto.Clone(m.config).(*netvmv1.Config)
	if err := edit(c); err != nil {
		m.mu.Unlock()
		return err
	}
	if proto.Equal(c, m.config) {
		m.mu.Unlock()
		return nil
	}
	c.Generation = m.config.Generation + 1
	if err := ValidateConfig(c); err != nil {
		m.mu.Unlock()
		return agentipc.Explain("netvm: configuration", errRefused.Error(), err)
	}
	if err := m.store(m.kept(c)); err != nil {
		m.mu.Unlock()
		return err
	}
	comparison := proto.Clone(c).(*netvmv1.Config)
	comparison.Generation = m.config.Generation
	comparison.DhcpHostname = m.config.DhcpHostname
	// Learned of the network in use, WPA3 leaves it as it is.
	for _, n := range comparison.Connections {
		if i := slices.IndexFunc(m.config.Connections, func(old *netvmv1.Connection) bool { return old.Id == n.Id }); i >= 0 {
			n.Wpa3, n.Wpa3Organization = m.config.Connections[i].Wpa3, m.config.Connections[i].Wpa3Organization
		}
	}
	pathChanged := !proto.Equal(comparison, m.config)
	if pathChanged {
		m.mediumFloor = c.Generation
		m.mediumCarry = false
	} else if m.status != nil && m.status.Generation == m.config.Generation {
		m.mediumFloor = m.status.Generation
		m.mediumCarry = true
	}
	m.config = c
	port := m.port
	m.mu.Unlock()
	if pathChanged && m.NetworkChanged != nil {
		m.NetworkChanged()
	}
	if port == nil {
		return nil
	}
	return agentipc.Explain("netvm: configuration not sent", "Le réglage est enregistré, mais le réseau ne répond pas pour le moment. Réessayez.",
		m.send(port, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Config{Config: m.sent(c)}}))
}

// SetWiFi turns the Wi-Fi radio on or off.
func (m *Manager) SetWiFi(enabled bool) error {
	if enabled && m.rules().ForbidWiFi {
		return ErrNoWiFi
	}
	return m.change(func(c *netvmv1.Config) error { c.WifiEnabled = enabled; return nil })
}

// SetEthernet lets an Ethernet card connect, or keeps it off.
func (m *Manager) SetEthernet(mac string, enabled bool) error {
	if err := macs([]string{mac}); err != nil {
		return err
	}
	return m.change(func(c *netvmv1.Config) error {
		if _, forbidden := m.relayed(mac); forbidden && enabled {
			return ErrForbidden
		}
		c.EthernetDisabled = slices.DeleteFunc(c.EthernetDisabled, func(s string) bool { return s == mac })
		if !enabled {
			c.EthernetDisabled = append(c.EthernetDisabled, mac)
		} else {
			// An explicit connect also retries an already enabled card.
			c.Generation++
		}
		return nil
	})
}

// Save keeps the connection to a network, replacing the one of the same
// name, and returns its identifier. Tried, the VM gets it at once, the store
// only once the network accepts it (Confirm), or never (Revert).
func (m *Manager) Save(n *netvmv1.Connection, tried bool) (string, error) {
	return m.save(n, tried, nil)
}

func (m *Manager) save(n *netvmv1.Connection, tried bool, checked *Rules) (string, error) {
	n = proto.Clone(n).(*netvmv1.Connection)
	err := m.change(func(c *netvmv1.Config) error {
		if checked != nil && !reflect.DeepEqual(*checked, m.rules()) {
			return errRefused
		}
		for i, old := range c.Connections {
			if string(old.Ssid) == string(n.Ssid) {
				if tried {
					m.try(old.Id, old)
				}
				if n.Address == nil {
					n.Address, n.Automatic = old.Address, old.Automatic
				}
				n.Id = old.Id
				inheritWPA3(n, old)
				c.Connections[i] = n
				return nil
			}
		}
		id, err := newID()
		if err != nil {
			return err
		}
		n.Id = id
		if tried {
			m.try(id, nil)
		}
		c.Connections = append(c.Connections, n)
		return nil
	})
	return n.Id, err
}

// try marks the connection id as tried, its former version former, nil for
// a new network; a connection already tried keeps its first former
// version. The caller holds m.mu.
func (m *Manager) try(id string, former *netvmv1.Connection) {
	if m.trying == nil {
		m.trying = map[string]*netvmv1.Connection{}
	}
	if _, ok := m.trying[id]; !ok {
		if former != nil {
			former = proto.Clone(former).(*netvmv1.Connection)
		}
		m.trying[id] = former
	}
}

// kept is what the store keeps of the configuration c: the connections
// being tried as they were before. The caller holds m.mu.
func (m *Manager) kept(c *netvmv1.Config) *netvmv1.Config {
	if len(m.trying) == 0 {
		return c
	}
	c = proto.Clone(c).(*netvmv1.Config)
	var list []*netvmv1.Connection
	for _, n := range c.Connections {
		former, tried := m.trying[n.Id]
		switch {
		case !tried:
			list = append(list, n)
		case former != nil:
			list = append(list, former)
		}
	}
	c.Connections = list
	return c
}

// Confirm keeps the connection id the network accepted.
func (m *Manager) Confirm(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.trying[id]; !ok {
		return
	}
	delete(m.trying, id)
	// A successful explicit rejoin accepts the proposal again.
	for _, n := range m.config.Connections {
		if n.Id != id || !n.Organization {
			continue
		}
		if w := m.rules().orgWiFi(n.Ssid); w != nil && !w.Imposed && slices.Contains(m.config.Proposed, w.Key) {
			m.config = proto.Clone(m.config).(*netvmv1.Config)
			m.config.Proposed = slices.DeleteFunc(m.config.Proposed, func(k string) bool { return k == w.Key })
		}
		break
	}
	if err := m.store(m.kept(m.config)); err != nil {
		log.Printf("netvm: store: %v", err)
	}
}

// Revert gives the connection id the network refused its former version
// back, or forgets it, new: its password is never kept, nor tried again.
func (m *Manager) Revert(id string) {
	err := m.change(func(c *netvmv1.Config) error {
		former, ok := m.trying[id]
		if !ok {
			return nil
		}
		delete(m.trying, id)
		c.Connections = slices.DeleteFunc(c.Connections, func(n *netvmv1.Connection) bool { return n.Id == id })
		if former != nil {
			c.Connections = append(c.Connections, former)
		}
		return nil
	})
	if err != nil {
		log.Printf("netvm: connection %s: %v", id, err)
	}
}

// Forget forgets a connection and its secrets; the VM leaves its network.
func (m *Manager) Forget(id string) error {
	return m.change(func(c *netvmv1.Config) error {
		for _, n := range c.Connections {
			if n.Id != id {
				continue
			}
			if w := m.rules().orgWiFi(n.Ssid); w != nil && (n.Enterprise == nil || byCertificate(n.Enterprise)) {
				if w.Imposed {
					return m.rules().orgRefusal(ErrOrgImposed)
				}
				if !slices.Contains(c.Proposed, w.Key) {
					c.Proposed = append(c.Proposed, w.Key)
				}
			}
		}
		delete(m.trying, id)
		before := len(c.Connections)
		c.Connections = slices.DeleteFunc(c.Connections, func(n *netvmv1.Connection) bool { return n.Id == id })
		if len(c.Connections) == before {
			return os.ErrNotExist
		}
		return nil
	})
}

// Connections are the connections kept, without their secrets.
func (m *Manager) Connections() []*netvmv1.Connection {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	var list []*netvmv1.Connection
	for _, n := range m.config.Connections {
		list = append(list, &netvmv1.Connection{Id: n.Id, Ssid: n.Ssid, Security: n.Security, Hidden: n.Hidden, Wpa3: n.Wpa3})
	}
	return list
}

// Status is the latest state of the VM, nil while it does not run.
func (m *Manager) Status() *netvmv1.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == nil {
		return nil
	}
	return proto.Clone(m.status).(*netvmv1.Status)
}

// Running tells whether the VM runs and applied the latest configuration.
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.port != nil && m.status != nil && m.config != nil && m.status.Generation == m.config.Generation
}

// Run asks the VM for an action and waits for its result.
func (m *Manager) Run(ctx context.Context, action func(*netvmv1.Command)) (netvmv1.Failure, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTime)
	defer cancel()
	m.mu.Lock()
	port := m.port
	if port == nil {
		m.mu.Unlock()
		return 0, errors.New("network VM not started")
	}
	m.next++
	c := &netvmv1.Command{Id: m.next}
	action(c)
	done := make(chan netvmv1.Failure, 1)
	if m.commands == nil {
		m.commands = map[uint64]chan netvmv1.Failure{}
	}
	m.commands[c.Id] = done
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.commands, c.Id)
		m.mu.Unlock()
	}()
	if err := m.write.Write(ctx, port, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Command{Command: c}}, MaxFrame); err != nil {
		return 0, err
	}
	select {
	case f := <-done:
		return f, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (m *Manager) send(port net.Conn, msg *netvmv1.HostMessage) error {
	// When a configuration left, to tell one the VM refused (Snapshot).
	if msg.GetConfig() != nil {
		m.mu.Lock()
		m.configSent = time.Now()
		m.mu.Unlock()
	}
	return m.write.Write(context.Background(), port, msg, MaxFrame)
}

// GiveClock gives the VM the time of the computer; nothing while it is not
// connected: follow does, first.
func (m *Manager) GiveClock(ctx context.Context) error {
	m.mu.Lock()
	port := m.port
	m.mu.Unlock()
	now, ok := sysvm.Clock()
	if port == nil || !ok {
		return nil
	}
	return m.write.Write(ctx, port, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Clock{Clock: now}}, MaxFrame)
}

// refusedAfter is how long the VM may answer with its former configuration
// before the new one counts as refused: it answers at once after each
// attempt, a state sent just before it read the new one aside.
const refusedAfter = 5 * time.Second

// Stop finishes returning the cards. After Loop, a failed handback
// can be retried without tearing down links under an active VM.
func (m *Manager) Stop(ctx context.Context) error {
	if m.returned {
		return nil
	}
	if err := sysvm.Stop(ctx, m.Virsh, m.Config.Name); err != nil {
		return err
	}
	cleanup, cancel := context.WithTimeout(ctx, sysvm.VirshTime)
	defer cancel()
	if err := RemoveLinks(cleanup, m.Command); err != nil {
		return err
	}
	if err := cleanup.Err(); err != nil {
		return err
	}
	m.returned = true
	return nil
}

// Loop keeps the VM running until ctx ends, then destroys it. Each start
// begins again from the image, with the connections kept.
func (m *Manager) Loop(ctx context.Context) {
	m.returned = false
	if m.Virsh == nil {
		m.Virsh = sysvm.Virsh
	}
	defer func() {
		// The Wi-Fi and the cables as the person left them, before the
		// computer gets the cards back (keep.go).
		handBack, cancel := context.WithTimeout(context.WithoutCancel(ctx), sysvm.VirshTime)
		m.handBack(handBack)
		cancel()
		if err := m.Stop(context.WithoutCancel(ctx)); err != nil {
			log.Printf("netvm: stop: %v", err)
		}
	}()
	// The cable of each relayed card, and of each card of a device lent,
	// given to the VM after each start.
	started := make(chan struct{}, 1)
	go m.followCables(ctx, started)
	var restarts sysvm.Restarts
	for ctx.Err() == nil {
		began := time.Now()
		if err := m.start(ctx); err != nil {
			if ctx.Err() == nil {
				log.Printf("netvm: start: %v", err)
			}
		} else {
			select {
			case started <- struct{}{}:
			default:
			}
			if err := m.follow(ctx); err != nil && ctx.Err() == nil {
				log.Printf("netvm: %v; starting again", err)
			}
		}
		// Down before the change is told (disconnected).
		if ctx.Err() == nil {
			m.mu.Lock()
			m.down = true
			m.mu.Unlock()
		}
		m.disconnected()
		select {
		case <-ctx.Done():
		case <-time.After(restarts.After(began)):
		}
	}
}

// Loss of the VM changes the visible state even without an uplink.
func (m *Manager) disconnected() {
	m.mu.Lock()
	uplink := m.uplink() != ""
	changed := m.port != nil || m.status != nil
	m.port, m.status, m.unaddressed = nil, nil, nil
	for id, done := range m.commands {
		done <- netvmv1.Failure_FAILURE_FAILED
		delete(m.commands, id)
	}
	m.mu.Unlock()
	if uplink && m.NetworkChanged != nil {
		m.NetworkChanged()
	}
	m.syncUSB()
	if changed && m.Changed != nil {
		m.Changed()
	}
}

// Recheck after taking usbMu so that a late status cannot undo a stop
// or a policy change. Never hold the network lock across a USB callback.
func (m *Manager) syncUSB() {
	if m.USBReady == nil {
		return
	}
	m.usbMu.Lock()
	defer m.usbMu.Unlock()
	m.mu.Lock()
	r := m.rules()
	ready := m.Config.USB && !r.ForbidRelayed && !r.ForbidCable && m.port != nil &&
		m.status != nil && m.config != nil && m.status.Generation == m.config.Generation
	m.mu.Unlock()
	if ready != m.usbReady {
		m.usbReady = ready
		m.USBReady(ready)
	}
}

func (m *Manager) start(ctx context.Context) error {
	if err := sysvm.VerifyImage(m.Config.Kernel, m.Config.Initramfs); err != nil {
		return err
	}
	if err := m.Links(ctx); err != nil {
		return err
	}
	_, _ = m.Virsh(ctx, nil, "destroy", m.Config.Name)
	config := m.Config
	config.Lent = m.lentCards()
	return sysvm.Create(ctx, m.Virsh, m.Prepare, sysvm.NetworkAccount, DomainXML(config))
}

// follow connects to the port of the running VM, gives it the connections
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
	read := func(msg *netvmv1.VmMessage) error {
		_ = conn.SetReadDeadline(time.Now().Add(silence))
		if err := frame.Read(conn, msg, MaxFrame, nil); err != nil {
			return err
		}
		return ValidateVM(msg)
	}
	var hello netvmv1.VmMessage
	if err := read(&hello); err != nil {
		return err
	}
	if hello.GetHello() == nil {
		return errors.New("no hello")
	}
	log.Printf("netvm: agent started on kernel %s", hello.GetHello().Kernel)
	m.mu.Lock()
	m.load()
	m.port, m.down = conn, false
	m.status = nil
	m.mediumFloor = m.config.Generation
	m.mediumCarry = false
	m.inRange, m.plugged, m.activeID, m.asked = nil, nil, "", nil
	m.secrets.started()
	config := m.config
	m.mu.Unlock()
	if err := m.GiveClock(ctx); err != nil {
		return err
	}
	if err := m.send(conn, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Config{Config: m.sent(config)}}); err != nil {
		return err
	}
	for {
		var msg netvmv1.VmMessage
		if err := read(&msg); err != nil {
			return err
		}
		switch b := msg.Body.(type) {
		case *netvmv1.VmMessage_Status:
			m.mu.Lock()
			// The networks it says in range, whatever the generation: those
			// it may ask the secret of (secret.go).
			m.inRange = map[string]bool{}
			for _, n := range b.Status.GetWifi().GetNetworks() {
				m.inRange[string(n.Ssid)] = true
			}
			m.plugged = map[string]bool{}
			m.cards = nil
			for _, e := range b.Status.Ethernet {
				m.cards = append(m.cards, e.Mac)
				if e.Carrier {
					m.plugged[e.Mac] = true
				}
			}
			m.activeID = ""
			if a := b.Status.Active; a != nil && a.State != netvmv1.ActiveState_ACTIVE_STATE_DISCONNECTING {
				m.activeID = a.Connection
			}
			m.followAsked(b.Status)
			if b.Status.Generation != m.config.Generation {
				future := b.Status.Generation > m.config.Generation
				m.mu.Unlock()
				if future {
					return errors.New("future network generation")
				}
				continue
			}
			before := m.uplink()
			restored := online(b.Status) && !online(m.status)
			applied := m.status == nil || m.status.Generation != b.Status.Generation
			differs := m.status == nil || !proto.Equal(m.status, b.Status)
			m.status = b.Status
			m.waitAddress(b.Status, time.Now())
			changed := m.uplink() != before
			m.mu.Unlock()
			if changed && m.NetworkChanged != nil {
				m.NetworkChanged()
			}
			if applied {
				m.syncUSB()
			}
			if restored && m.InternetRestored != nil {
				m.InternetRestored()
			}
			if differs && m.Changed != nil {
				m.Changed()
			}
			m.keepCardsOff()
			m.keepAddresses()
			m.keepCertificate()
			m.learnWPA3(b.Status)
			m.forgetNames(ctx, b.Status)
		case *netvmv1.VmMessage_Result:
			m.mu.Lock()
			if done, ok := m.commands[b.Result.Command]; ok {
				done <- b.Result.Failure
				delete(m.commands, b.Result.Command)
			}
			m.mu.Unlock()
		case *netvmv1.VmMessage_SecretRequest:
			answer := m.secret(b.SecretRequest, time.Now())
			if err := m.send(conn, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Secret{Secret: answer}}); err != nil {
				return err
			}
		case *netvmv1.VmMessage_SignRequest:
			if err := m.signature(conn, b.SignRequest); err != nil {
				return err
			}
		default:
			return errors.New("unexpected message")
		}
	}
}

// learnWPA3 keeps, in the connection of a personal network, that it was
// joined by WPA3: never again WPA2, even after a restart of the VM. Only a
// join proves the network, not its offer, which anyone may broadcast under
// its name (ARCHITECTURE.md 11.6.3). A status of an earlier configuration,
// maybe of another password, tells nothing.
func (m *Manager) learnWPA3(s *netvmv1.Status) {
	if !s.GetActive().GetWpa3() {
		return
	}
	err := m.change(func(c *netvmv1.Config) error {
		if s.Generation != c.Generation {
			return nil
		}
		for _, n := range c.Connections {
			if n.Id != s.Active.Connection || n.Security != netvmv1.Security_SECURITY_PERSONAL {
				continue
			}
			if password, org := m.rules().orgPassword(n); org {
				n.Wpa3Organization = orgWPA3(n.Id, password)
			} else {
				n.Wpa3 = true
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("netvm: WPA3: %v", err)
	}
}

// forgetNames empties the names the host keeps when the network changes, or
// when it stops or starts intercepting the traffic: a captive portal answers
// with its own address for any name, which must not outlive it. The host
// asks the firewall VM, on a link that stays: systemd-resolved sees nothing.
func (m *Manager) forgetNames(ctx context.Context, s *netvmv1.Status) {
	network := s.Connectivity.String()
	if u := s.Uplink; u != nil {
		network += " " + u.Gateway + " " + strings.Join(u.Resolvers, " ")
	}
	m.mu.Lock()
	same := m.namesOf == network
	m.namesOf = network
	m.mu.Unlock()
	if same {
		return
	}
	if err := m.command(ctx, "/usr/bin/resolvectl", "flush-caches"); err != nil {
		log.Printf("netvm: names of the host: %v", err)
		m.mu.Lock()
		m.namesOf = ""
		m.mu.Unlock()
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

// sent is what the VM receives of the configuration c: given, each secret
// replaced by its mark, which the VM gives back when it asks for it
// (secret.go). It takes m.mu.
func (m *Manager) sent(c *netvmv1.Config) *netvmv1.Config {
	c = m.given(c)
	for _, n := range c.Connections {
		if n.Security == netvmv1.Security_SECURITY_OPEN || byCertificate(n.Enterprise) {
			continue
		}
		n.Secret = m.mark(n)
		n.Password = ""
		if n.Enterprise != nil {
			n.Enterprise.Password = ""
		}
	}
	for _, w := range c.Wired {
		if w.Enterprise != nil && !byCertificate(w.Enterprise) {
			w.Secret = m.markWired(w)
			w.Enterprise.Password = ""
		}
	}
	return c
}

// mark is the mark of the secret of n: keyed by markKey, which the VM never
// gets, it changes with the secret and tells nothing of it.
func (m *Manager) mark(n *netvmv1.Connection) []byte {
	return m.markOf(n.Id, n.Password, n.GetEnterprise().GetIdentity(), n.GetEnterprise().GetPassword())
}

// markWired is the mark of the account of the card of w, as mark; apart
// from those of the connections, whose identifiers are never a MAC address.
func (m *Manager) markWired(w *netvmv1.Wired) []byte {
	return m.markOf(wiredSecretID(w.Mac), "", w.GetEnterprise().GetIdentity(), w.GetEnterprise().GetPassword())
}

func (m *Manager) markOf(id string, parts ...string) []byte {
	m.mu.Lock()
	if m.markKey == nil {
		m.markKey = make([]byte, 32)
		if _, err := rand.Read(m.markKey); err != nil {
			panic(err)
		}
	}
	key := m.markKey
	m.mu.Unlock()
	h := hmac.New(sha256.New, key)
	h.Write([]byte(id))
	for _, part := range parts {
		h.Write([]byte{0})
		h.Write([]byte(part))
	}
	return h.Sum(nil)[:MarkSize]
}

// given is what the VM may know of the configuration c, secrets included:
// without the open networks when they are forbidden, the weak ones refused
// by the VM itself when they are, the relayed cards and the network adapters
// on USB off when they are forbidden, the fixed addresses as the MDM gives
// and allows them (address.go), and the captive portal test of the policy.
// The store keeps them all, for the day they are allowed. It takes m.mu.
func (m *Manager) given(c *netvmv1.Config) *netvmv1.Config {
	r := m.rules()
	c = proto.Clone(c).(*netvmv1.Config)
	c.WeakForbidden = r.ForbidWeak
	if r.ForbidWiFi {
		c.WifiEnabled = false
	}
	c.PortalUrl, c.PortalAnswer = r.PortalURL, r.PortalAnswer
	c.Connections = givenConnections(c.Connections, r)
	defer m.withCertificate(c, r)
	// osixia-atoll-agent's own marks.
	c.Proposed = nil
	for _, w := range c.Wired {
		if a := r.Cable; a != nil && invalidLogin(w.Enterprise, a.Method, a.Domain, a.Authority, a.Imposed) {
			w.Enterprise = nil
		}
		if w.Enterprise != nil {
			w.Enterprise.FollowsPolicy = false
		}
	}
	m.mu.Lock()
	m.givenCards = m.cards
	giveAddresses(c, r, m.cards)
	off := m.offCards(r)
	m.cardsOff = off
	if r.ForbidRelayed || r.ForbidCable {
		for _, r := range m.Config.Relayed {
			off = append(off, r.MAC)
		}
		for _, mac := range off {
			if !slices.Contains(c.EthernetDisabled, mac) {
				c.EthernetDisabled = append(c.EthernetDisabled, mac)
			}
		}
	}
	m.mu.Unlock()
	return c
}

// givenConnections are the connections of list the VM may join under the
// rules r, those of the organisation with its password, without
// osixia-atoll-agent's own marks; list is changed.
func givenConnections(list []*netvmv1.Connection, r Rules) []*netvmv1.Connection {
	if r.ForbidOpen {
		list = slices.DeleteFunc(list, func(n *netvmv1.Connection) bool { return n.Security == netvmv1.Security_SECURITY_OPEN })
	}
	list = slices.DeleteFunc(list, func(n *netvmv1.Connection) bool {
		w := r.orgWiFi(n.Ssid)
		if w == nil {
			return r.OnlyOrg || n.Organization || byCertificate(n.Enterprise)
		}
		if n.Security != w.Security {
			return true
		}
		if n.Enterprise != nil {
			return invalidLogin(n.Enterprise, w.Method, w.Domain, w.Authority, w.Imposed)
		}
		if password, org := r.orgPassword(n); org {
			n.Wpa3 = provenWPA3(n, password)
			n.Password, n.Hidden = password, w.Hidden
		}
		return false
	})
	for _, n := range list {
		n.Organization, n.Wpa3Organization = false, nil
		if n.Enterprise != nil {
			n.Enterprise.FollowsPolicy = false
		}
	}
	return list
}

// offCards are the MAC addresses of the cards the VM reports that the
// rules r keep off: all without cable, those on USB without relayed cards.
// The caller holds m.mu.
func (m *Manager) offCards(r Rules) []string {
	var macs []string
	if m.status != nil {
		for _, e := range m.status.Ethernet {
			if r.ForbidCable || e.Usb && r.ForbidRelayed {
				macs = append(macs, e.Mac)
			}
		}
	}
	return macs
}

// Rules are the decisions of the policy on the networks the VM joins
// (policy.NetworkKinds) and its captive portal test.
type Rules struct {
	// ForbidOpen and ForbidWeak forbid joining the open networks, and those
	// of weak security, WPA or WPA2 with TKIP; WEP is never joined.
	ForbidOpen, ForbidWeak bool
	// ForbidRelayed keeps off the relayed cards (Config.Relayed) and the
	// network adapters on USB.
	ForbidRelayed bool
	// ForbidWiFi keeps the Wi-Fi off, ForbidCable every Ethernet card.
	ForbidWiFi, ForbidCable bool
	// PortalURL and PortalAnswer are the captive portal test (ARCHITECTURE.md
	// 9.4): a plain HTTP address and its exact answer when nothing
	// intercepts; empty, no test.
	PortalURL, PortalAnswer string
	// OrgWiFis are the Wi-Fi networks of the organisation, OnlyOrg keeps
	// the others off, Cable is how the cables sign in, nil for as the
	// person says (org.go).
	OrgWiFis []OrgWiFi
	OnlyOrg  bool
	Cable    *OrgCable
	// OrgBy and OnlyOrgBy are who set OrgWiFis and OnlyOrg (policy.SetBy
	// of wifiNetworks and networkKinds), said by their refusals; empty:
	// the administrator.
	OrgBy, OnlyOrgBy string
	// Addresses are the fixed addresses the MDM gives this computer,
	// NoOwnAddress forbids the person to enter one, as set by
	// NoOwnAddressBy (address.go).
	Addresses      []OrgAddress
	NoOwnAddress   bool
	NoOwnAddressBy string
}

// rules are the rules of the moment.
func (m *Manager) rules() Rules {
	if r := m.ruled.Load(); r != nil {
		return *r
	}
	return m.Config.Rules
}

// SetRules applies new rules of the policy while the VM runs: the VM gets
// its configuration again under a new generation, without the networks and
// the cards they forbid, and the relayed cards of the host are joined again,
// or kept down. A network joined that they forbid is left at once.
func (m *Manager) SetRules(ctx context.Context, r Rules) error {
	before := m.rules()
	if reflect.DeepEqual(before, r) {
		return nil
	}
	m.mu.Lock()
	m.ruled.Store(&r)
	m.load()
	m.config = proto.Clone(m.config).(*netvmv1.Config)
	if !reflect.DeepEqual(before.OrgWiFis, r.OrgWiFis) {
		m.config = m.kept(m.config)
		clear(m.trying)
	}
	if m.personal != nil && organize(m.config, r) {
		if err := m.store(m.kept(m.config)); err != nil {
			log.Printf("netvm: store: %v", err)
		}
	}
	m.config.Generation++
	m.mediumFloor = m.config.Generation
	m.mediumCarry = false
	c, port := m.config, m.port
	m.mu.Unlock()
	if r.ForbidRelayed || r.ForbidCable {
		m.syncUSB()
	}
	if m.Changed != nil {
		m.Changed()
	}
	if m.NetworkChanged != nil {
		m.NetworkChanged()
	}
	var err error
	if port != nil {
		err = m.send(port, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Config{Config: m.sent(c)}})
	}
	if (before.ForbidRelayed || before.ForbidCable) != (r.ForbidRelayed || r.ForbidCable) && len(m.Config.Relayed) > 0 {
		err = errors.Join(err, m.relayLinks(ctx))
	}
	if (before.ForbidRelayed || before.ForbidCable) != (r.ForbidRelayed || r.ForbidCable) {
		err = errors.Join(err, m.relayLent(ctx))
	}
	return err
}

// keepCardsOff gives the VM its configuration again when it reports a card
// the rules keep off and it was not told: plugged since.
func (m *Manager) keepCardsOff() {
	r := m.rules()
	if !r.ForbidRelayed && !r.ForbidCable {
		return
	}
	m.mu.Lock()
	fresh := slices.ContainsFunc(m.offCards(r), func(mac string) bool { return !slices.Contains(m.cardsOff, mac) })
	var c *netvmv1.Config
	port := m.port
	if fresh && port != nil && m.config != nil {
		m.config = proto.Clone(m.config).(*netvmv1.Config)
		m.config.Generation++
		c = m.config
	}
	m.mu.Unlock()
	if c == nil {
		return
	}
	if err := m.send(port, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Config{Config: m.sent(c)}}); err != nil {
		log.Printf("netvm: card kept off: %v", err)
	}
}

// UplinkAddress is the address the network gives the VM, as a prefix, empty
// while it has none.
func (m *Manager) UplinkAddress() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == nil || m.status.Uplink == nil {
		return ""
	}
	return m.status.Uplink.Address
}

// Upstream are the resolvers and the time servers the network gives the VM,
// none while it has none.
func (m *Manager) Upstream() (resolvers, ntp []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == nil || m.status.Uplink == nil {
		return nil, nil
	}
	return slices.Clone(m.status.Uplink.Resolvers), slices.Clone(m.status.Uplink.Ntp)
}

// The ways the computer is connected (Medium).
const (
	Wired = "wired"
	WiFi  = "wifi"
)

// Medium tells how the computer is connected, by the card its traffic leaves
// through, Wired or WiFi; empty while it is not.
func (m *Manager) Medium() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.medium()
}

// medium is Medium; the caller holds m.mu.
func (m *Manager) medium() string {
	switch {
	case m.port == nil || m.config == nil || m.status == nil || m.status.Uplink == nil || (!m.mediumCarry && m.status.Generation != m.config.Generation) || m.status.Generation < m.mediumFloor || m.status.Generation > m.config.Generation:
		return ""
	case m.status.Uplink.Wifi:
		return WiFi
	}
	return Wired
}

func online(s *netvmv1.Status) bool {
	return s.GetConnectivity() == netvmv1.Connectivity_CONNECTIVITY_FULL && s.GetUplink().GetGateway() != ""
}

// uplink is what the tunnels depend on in the state of the VM, empty while
// it is not connected: the caller holds m.mu. Its regular state, the same,
// changes nothing.
func (m *Manager) uplink() string {
	if m.status == nil || m.status.Uplink == nil {
		return ""
	}
	u, a := m.status.Uplink, m.status.Active
	return fmt.Sprint(u.Wifi, u.Address, u.Gateway, u.Resolvers, a.GetConnection(), a.GetEthernet(), m.status.Connectivity)
}

// Diagnosis says what of the network keeps a tunnel from coming up, from
// the state of the VM alone, empty when nothing does (ARCHITECTURE.md 9.3):
// the test of the network only says it, and decides nothing.
func (m *Manager) Diagnosis() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.status.GetConnectivity() == netvmv1.Connectivity_CONNECTIVITY_IPV6_ONLY:
		return "Atoll ne peut pas accéder à Internet sur ce réseau IPv6. Essayez un autre réseau."
	case m.status == nil || m.status.Uplink == nil:
		return "Cet ordinateur n’est connecté à aucun réseau."
	case m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_PORTAL:
		return "Le réseau demande de se connecter sur sa page."
	case m.status.Uplink.Gateway == "", m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_NONE,
		m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_LIMITED:
		return "Le réseau ne donne pas accès à Internet."
	}
	return ""
}

// SetHostname sets the name the cards give in DHCP, a host name label
// (publicname.Hostname), empty for none: the VM gets it at once, and its
// connections at their next join. osixia-atoll-agent gives it again at each start,
// from the public name it keeps.
func (m *Manager) SetHostname(hostname string) error {
	if !publicname.ValidHostname(hostname) {
		return errors.New("nom réseau invalide")
	}
	return m.change(func(c *netvmv1.Config) error { c.DhcpHostname = hostname; return nil })
}
