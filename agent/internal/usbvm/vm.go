package usbvm

import (
	"context"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/sysvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The VM sends its inventory at least every 5 s: silent for silence, it is
// started again. A failed start is retried after retry.
const (
	silence = 15 * time.Second
	// startup is how long the VM has to say hello: its agent loads the
	// drivers of the devices first, each waiting for its device, which a
	// slow device behind a hub, such as those of a USB-C dock, holds some
	// 15 s per attempt: 20 s measured with a USB-C dock (16 novembre 2026),
	// twice that allowed. Its heartbeat then comes within silence.
	startup = 40 * time.Second
	retry   = 2 * time.Second
)

// Manager keeps the VM running from its image and holds the inventory it
// last sent.
type Manager struct {
	// session is the account of the session set after the start.
	session sessionAccount
	Config  Config
	// Changed tells that what Agent gives changed: a device, the VM, a key
	// of a code typed. Called with the lock held; it must not take it.
	Changed func()
	// FallsBack tells, when the VM keeps failing, whether the host takes back
	// its controllers, for its keyboards and mice; nil, it does. Otherwise
	// they stay at the VM, which starts again, at the risk of a desktop
	// computer left without keyboard until it restarts (ARCHITECTURE.md
	// 11.6.1, « Défaillance »).
	FallsBack func() bool
	// Virsh drives libvirt; sysvm.Virsh by default.
	Virsh func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)

	mu sync.Mutex
	// leastMemory is the least memory the running VM had left, in KiB.
	leastMemory uint64
	connected   bool
	// fallback tells that the VM failed and the host took back its
	// controllers, for its keyboards and mice.
	fallback bool
	devices  []*usbvmv1.Device
	// cid is the vsock address of the running VM, 0 before it starts.
	cid uint32
	// relays holds the devices given to the environments, by bus identifier.
	relays map[string]*relay
	// A handoff invalidates all writers for that device, even if the islet
	// returns it before the next part. Only present devices have entries.
	writeAccess     map[string]uint64
	nextWriteAccess uint64
	// qemuPIDs only locates a process; qemu rechecks its owner and command
	// line on every call. Protected by mu, never an authorization cache.
	qemuPIDs map[string]int
	// networkLinks holds the network adapters given to the network VM, by bus
	// identifier (network.go).
	networkLinks map[string]*networkLink
	networkReady bool
	// audio holds the sockets of the sound cards, by bus identifier and
	// direction (audio.go).
	audio map[string]*relay
	// BluetoothVM opens the stream to the Bluetooth VM, where the adapters
	// held go instead of the host (ARCHITECTURE.md 11.6.4); nil keeps them
	// on the host.
	BluetoothVM BluetoothDriver
	// adapterHeld is what SetAdapter was last told.
	adapterHeld bool
	// Used, when set, is told, in its own goroutine, of a keyboard or a mouse
	// that reaches the host for the first time since it was plugged in:
	// identity as the device declares it (vendor:product:serial), its
	// name, whether a keyboard; osixia-atoll-agent retains it (internal/retained).
	Used func(identity, name string, keyboard bool)
	// Wanted controls the VM, including access to the organization file.
	// InputAllowed independently gates input before a space opens. The
	// exception applies only to the first keyboard, never its other inputs.
	Wanted       func() bool
	InputAllowed func(firstKeyboard bool) bool
	// wanted wakes the wait of Run.
	wanted chan struct{}
	// awayKept tells that the controllers were kept from the host.
	awayKept bool
	// BootAdmits, when set, tells whether a keyboard present when osixia-atoll-agent
	// starts is retained (ARCHITECTURE.md 11.6.1). Unset, all.
	BootAdmits func(identity string) bool
	// FirstKeyboard permits one exception before the first opening when
	// there is no built-in keyboard. Consumed under mu on the first keyboard.
	FirstKeyboard func() bool
	// LockAdmits, when set, tells whether a keyboard plugged in later passes
	// at once: while the computer is locked, one the person retained
	// (ARCHITECTURE.md 11.1.3). Read with m.mu held: it must not take it,
	// nor wait. Unset, none.
	LockAdmits func(identity string) bool
	// IsletsLocked, when set and true, keeps every device from the islets:
	// the vault the person must open first is closed (ARCHITECTURE.md 2.1),
	// or the computer is locked; a keyboard accepted then serves only to
	// open or unlock, and waits again once it is false (ARCHITECTURE.md
	// 11.6.1).
	// Read with m.mu held: it must not take it, nor wait.
	IsletsLocked func() bool
	// GiveUp, when set, is asked once the VM keeps failing: true, it stops
	// instead of the fallback to the keyboards and mice, the computer taking
	// back the whole USB (Release).
	GiveUp func() bool
	// adapters holds the Bluetooth adapters of the VM held for the host, by
	// bus identifier (bluetooth.go).
	adapters map[string]context.CancelFunc
	// notHeld is, by bus, the last reason told why a Bluetooth adapter of
	// the VM is not held, so that it is logged once (syncBluetooth).
	notHeld map[string]string
	// runs checks the QEMU of a domain, runs by default; for the tests.
	runs func(pid int, domain string) bool
	// inputs are the input devices of the VM replayed on the host, by their
	// identifier in the VM; admissions and boot decide which reach it
	// (input.go). newInput creates a replay, a virtualInput by default.
	inputs     map[uint32]*inputDevice
	admissions map[string]*admission
	boot       map[string]string
	// bootStart and bootChanged are when the first inventory came and when
	// the devices present last changed, until bootFixed (admit). now is
	// time.Now by default; for the tests.
	bootStart, bootChanged time.Time
	bootFixed              bool
	// appeared tells when each device of the VM came, by bus identifier,
	// for the pointers near a keyboard that waits; settleStart,
	// settleChanged and settled follow the inventory of each VM until it
	// settles, as boot for the first (appear, input.go).
	appeared                   map[string]appearance
	settleStart, settleChanged time.Time
	settled                    bool
	now                        func() time.Time
	newInput                   func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error)
	// inputStream is the Input stream to the VM, where inputWrite serialises
	// the lights sent back.
	inputStream *os.File
	inputWrite  sync.Mutex
	// lendings are the devices that need lending to the computer, by bus
	// identifier (lend.go). LendMode gives the policy, LendAsk when nil;
	// CanLend tells why the computer cannot drive them, empty when it can.
	lendings  map[string]*lending
	LendMode  func() policy.Lend
	LendSetBy func() string
	CanLend   func() string
	// LendMemory keeps the docks lent without question, across the USB VMs
	// (lendmemory.go); nil keeps none.
	LendMemory *LendMemory
	// LentNetwork is the network VM of the moment, nil without: the network
	// card of a device lent goes to it, or stays unauthorized.
	LentNetwork func() LentNetwork
	// keyHeld is the security key held for a vault, which serves no
	// environment meanwhile (seckey.go).
	keyHeld string
	// devicesChanged is closed when the devices present change, for
	// SecurityKeys, made on demand; devicesGen counts the changes.
	devicesChanged chan struct{}
	devicesGen     uint64
	// seenKeys are the security keys plugged in, noted while the VM drives
	// them: given to an environment, a key no longer tells it is one.
	seenKeys map[string]bool
}

// Devices returns the devices of the VM, and whether its agent is connected;
// they are copies.
func (m *Manager) Devices() ([]*usbvmv1.Device, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*usbvmv1.Device, len(m.devices))
	for i, d := range m.devices {
		out[i] = proto.Clone(d).(*usbvmv1.Device)
	}
	return out, m.connected
}

// Run keeps the VM running until ctx ends, then destroys it. Each start
// begins again from the image: a VM that stops or falls silent is destroyed
// and started anew.
func (m *Manager) Run(ctx context.Context) {
	if m.Virsh == nil {
		m.Virsh = sysvm.Virsh
	}
	defer func() {
		if err := m.Stop(context.WithoutCancel(ctx)); err != nil {
			log.Printf("usbvm: stop: %v", err)
		}
	}()
	defer m.detachAll()
	defer m.endLendings()
	// Lendings left by a osixia-atoll-agent that stopped without ending them.
	vhciDetachAll()
	if err := m.guard(); err != nil {
		log.Printf("usbvm: admission guard: %v; not started", err)
		return
	}
	if err := m.holdPorts(); err != nil {
		log.Printf("usbvm: %v: not started", err)
		return
	}
	failed := 0
	wanted := m.wantedCh()
	for ctx.Err() == nil {
		if m.Wanted != nil && !m.Wanted() {
			m.keepAway(ctx)
			select {
			case <-ctx.Done():
			case <-wanted:
			}
			continue
		}
		started := time.Now()
		if err := m.start(ctx); err != nil {
			if ctx.Err() == nil {
				log.Printf("usbvm: start: %v", err)
			}
		} else if err := m.follow(ctx); err != nil && ctx.Err() == nil {
			log.Printf("usbvm: %v; starting again", err)
		}
		m.set(false, nil)
		// A VM that keeps failing gives its controllers back to the host,
		// for its keyboards and mice (fallback.go).
		if failed++; time.Since(started) >= stable {
			failed = 0
		}
		if failed >= failures && len(m.Config.Controllers) > 0 && (m.FallsBack == nil || m.FallsBack()) && ctx.Err() == nil {
			// In an added session, the computer takes back the whole USB
			// (ARCHITECTURE.md 11.6.5): whoever stops this VM then calls
			// Release.
			if m.GiveUp != nil && m.GiveUp() {
				log.Printf("usbvm: the VM failed %d times: the computer takes back the USB", failures)
				return
			}
			if err := m.fallBack(ctx); err != nil {
				log.Printf("usbvm: fallback refused: %v", err)
			} else {
				<-ctx.Done()
				return
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
}

// Stop confirms that libvirt no longer has an active USB VM before the
// caller may authorize the host to take back its controllers.
func (m *Manager) Stop(ctx context.Context) error {
	return sysvm.Stop(ctx, m.Virsh, m.Config.Name)
}

// wantedCh is the channel Want signals, made once.
func (m *Manager) wantedCh() chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wanted == nil {
		m.wanted = make(chan struct{}, 1)
	}
	return m.wanted
}

// Want tells the VM waiting to start to look again whether it is wanted.
func (m *Manager) Want() {
	select {
	case m.wantedCh() <- struct{}{}:
	default:
	}
}

// keepAway keeps the controllers from the drivers of the host while the VM
// waits: on our ISO no driver of the computer holds them from the start
// (HoldControllers, ARCHITECTURE.md 11.6.2), and libvirt gives them to VFIO;
// elsewhere libvirt detaches them, as it would when the VM starts, the host
// then reading no USB. Once.
func (m *Manager) keepAway(ctx context.Context) {
	if m.awayKept {
		return
	}
	m.awayKept = true
	for _, p := range m.Config.Controllers {
		name := "pci_" + p.Domain + "_" + p.Bus + "_" + p.Slot + "_" + p.Function
		if _, err := m.virsh(ctx, nil, "nodedev-detach", name); err != nil {
			log.Printf("usbvm: %s not kept from the host while waiting: %v", name, err)
		}
	}
	log.Print("usbvm: not wanted before the opening: waiting")
}

func (m *Manager) virsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return m.Virsh(ctx, stdin, args...)
}

func (m *Manager) set(connected bool, devices []*usbvmv1.Device) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := !slices.EqualFunc(devices, m.devices, func(a, b *usbvmv1.Device) bool { return proto.Equal(a, b) })
	if m.Changed != nil && (changed || connected != m.connected) {
		defer m.Changed()
	}
	if changed || connected != m.connected {
		m.devicesGen++
		for bus := range m.writeAccess {
			if !connected || !slices.ContainsFunc(devices, func(d *usbvmv1.Device) bool { return d.BusId == bus }) {
				delete(m.writeAccess, bus)
			}
		}
		if m.devicesChanged != nil {
			close(m.devicesChanged)
			m.devicesChanged = nil
		}
	}
	m.connected, m.devices = connected, devices
	if !connected {
		// Invalidate the old VM before a new one can reuse its address.
		// Keep the islets' listening sockets for QEMU to reconnect.
		m.cid = 0
		// The next VM finds its devices again: they did not come then.
		m.settleStart, m.settled = time.Time{}, false
		m.releaseAdapters()
		m.syncNetwork(nil)
	}
	m.noteKeys()
	m.syncLends(connected, devices)
	if connected {
		m.admit(devices)
		m.refreshNetwork()
		m.syncBluetooth()
	}
	m.syncAudio()
	// A device unplugged from the VM leaves its environment; while the VM
	// starts again, its devices keep their sockets, where QEMU reconnects.
	for busID := range m.relays {
		// Revoke a relay that now declares a reserved function too.
		if connected && !slices.ContainsFunc(devices, func(d *usbvmv1.Device) bool {
			return d.BusId == busID && !IsNetworkAdapter(d) && !IsBluetoothAdapter(d) && !hostAudio(d)
		}) {
			m.detach(busID)
		}
	}
	if changed {
		log.Printf("usbvm: %d device(s)", len(devices))
	}
}

// start creates the VM from its configuration, after destroying a previous
// one. The domain is transient: libvirt forgets it once the VM stops.
func (m *Manager) start(ctx context.Context) error {
	if err := sysvm.VerifyImage(m.Config.Kernel, m.Config.Initramfs); err != nil {
		return err
	}
	_, _ = m.virsh(ctx, nil, "destroy", m.Config.Name)
	// A reserved device that is unplugged must not keep the VM, and the other
	// devices, from starting: keepReserved passes it on when it comes back.
	config := m.Config
	config.Devices = plugged(config.Devices)
	_, err := m.virsh(ctx, []byte(DomainXML(config)), "create", "/dev/stdin")
	return err
}

// follow connects to the port of the running VM and reads its messages until
// the connection fails, the VM falls silent or ctx ends.
func (m *Manager) follow(ctx context.Context) error {
	definition, err := m.virsh(ctx, nil, "dumpxml", m.Config.Name)
	if err != nil {
		return err
	}
	path, err := sysvm.ChannelPath(definition, Port)
	if err != nil {
		return err
	}
	cid, err := vsockCID(definition)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cid = cid
	m.leastMemory = 0
	m.mu.Unlock()
	// The keyboards and mice of the VM reach the host while it runs.
	inputCtx, stopInput := context.WithCancel(ctx)
	defer stopInput()
	go m.relayInput(inputCtx)
	go m.keepReserved(inputCtx)
	var conn net.Conn
	started := time.Now()
	for deadline := started.Add(startup); ; {
		if conn, err = net.Dial("unix", path); err == nil {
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
	return Read(&deadlineReader{conn: conn, wait: startup},
		func(h *usbvmv1.Hello) {
			log.Printf("usbvm: agent started on kernel %s, %v after the start of the VM", h.Kernel, time.Since(started).Round(100*time.Millisecond))
		},
		func(d *usbvmv1.Devices) {
			m.set(true, d.Devices)
			m.noteMemory(d.AvailableKib)
		}, nil)
}

// deadlineReader fails a read that waits longer than wait: startup for the
// first, silence for the others.
type deadlineReader struct {
	conn net.Conn
	wait time.Duration
}

func (r *deadlineReader) Read(b []byte) (int, error) {
	if r.wait == 0 {
		r.wait = silence
	}
	_ = r.conn.SetReadDeadline(time.Now().Add(r.wait))
	n, err := r.conn.Read(b)
	if n > 0 {
		r.wait = silence
	}
	return n, err
}

// Agent is the state of the VM for the local API of osixia-atoll-agent, with the
// environment each device is given to.
func (m *Manager) Agent() *agentv1.UsbVm {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Prune once for this coherent reply, rather than walking /proc again
	// through Holder for every device. Every new reply still checks afresh;
	// admission and connection authorization keep their own fresh checks.
	m.prune()
	state := &agentv1.UsbVm{Connected: m.connected, Fallback: m.fallback, LendMode: string(m.lendMode())}
	for _, r := range m.LendMemory.List() {
		state.Remembered = append(state.Remembered, &agentv1.RememberedLend{Identity: r.Identity, Name: r.Name})
	}
	for _, d := range m.Config.Devices {
		state.Reserved = append(state.Reserved, uint32(d.Vendor)<<16|uint32(d.Product))
	}
	for _, d := range m.devices {
		a := &agentv1.UsbDevice{BusId: d.BusId, VendorId: d.VendorId, ProductId: d.ProductId, Manufacturer: d.Manufacturer,
			Product: d.Product, Serial: d.Serial, DeviceClass: d.DeviceClass}
		for _, i := range d.Interfaces {
			a.Interfaces = append(a.Interfaces, &agentv1.UsbInterface{Class: i.Class, Subclass: i.Subclass, Protocol: i.Protocol})
		}
		if r := m.relays[d.BusId]; r != nil {
			a.Environment = r.environment
			a.Streaming = r.meter != nil && r.meter.Streaming()
		}
		a.Playback, a.Capture = d.Playback, d.Capture
		a.NetworkAdapter, a.WifiAdapter = IsNetworkAdapter(d), IsWiFiAdapter(d)
		if l := m.lendings[d.BusId]; l != nil {
			a.Lend, a.LendReason = l.agentState(), l.Reason
			a.LendIdentity, a.LendRemembered = l.identity, m.LendMemory.Has(l.identity)
		}
		a.Input = m.inputState(d.BusId)
		a.KeyboardCode = m.codeOf(d.BusId)
		if ad := m.admissions[d.BusId]; ad != nil && a.KeyboardCode != "" {
			a.KeyboardTyped, a.KeyboardFailures = string(ad.typed), uint32(ad.failures)
		}
		state.Devices = append(state.Devices, a)
	}
	return state
}

// noteMemory notes in the journal the least memory the VM had left since it
// started, as it tells, to size it (ARCHITECTURE.md 11.6, « Nature »): only noted, a VM that
// lies only misleads its own sizing.
func (m *Manager) noteMemory(kib uint64) {
	if kib == 0 {
		return
	}
	m.mu.Lock()
	lower := m.leastMemory == 0 || kib+4<<10 <= m.leastMemory
	if lower {
		m.leastMemory = kib
	}
	m.mu.Unlock()
	if lower {
		log.Printf("usbvm: %d MiB of memory left at least, of %d", kib>>10, m.Config.MemoryMiB)
	}
}
