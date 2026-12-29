package usbvm

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/sysvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The VM sends its inventory at least every 5 s: silent for silence, it is
// started again, its starts spaced out while it keeps failing
// (sysvm.Restarts).
const (
	silence = 15 * time.Second
	// startup is how long the VM has to say hello: its agent loads the
	// drivers of the devices first, each waiting for its device, which a
	// slow device behind a hub, such as those of a USB-C dock, holds some
	// 15 s per attempt: 20 s measured with a USB-C dock (16 novembre 2026),
	// twice that allowed. Its heartbeat then comes within silence.
	startup = 40 * time.Second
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
	// Listed tells that the inventory changed: a device already given to an
	// islet may declare other functions, which the rules judge again. Called
	// with the lock held; it must not take it, nor wait.
	Listed func()
	// Gone tells a device no longer plugged, or replaced by another on the
	// same socket, by its mark (plug.go), as Changed does. The VM stopping
	// unplugs nothing: what it no longer has is told once it settled again.
	Gone func(busID, mark string)
	// UPS tells what the UPS of the VM says, at each change, nil without
	// one or once the VM no longer answers. Called without the lock, one
	// call at a time.
	UPS func(*usbvmv1.Ups)
	ups *usbvmv1.Ups // last told, by the goroutine of Run alone
	// Back tells that the inventory of a VM started again settled, on its
	// own goroutine: Away is false from then on.
	Back func()
	// Virsh drives libvirt; sysvm.Virsh by default.
	Virsh func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	// Prepare publishes the account of the VM before each start
	// (sysvm.Create): without it, the VM does not start.
	Prepare func(context.Context, sysvm.Account) error
	// InputsMeanwhile, in an added session, leaves the computer its
	// keyboards and mice until the VM answers for the first time (taken).
	InputsMeanwhile bool
	taken           atomic.Bool

	mu sync.Mutex
	// plugs are the devices plugged in, by bus identifier (plug.go);
	// returning, that the inventory of a VM started again has not settled.
	plugs     map[string]*plugging
	returning bool
	// leastMemory is the least memory the running VM had left, in KiB.
	leastMemory uint64
	connected   bool
	// down: the VM stopped, or did not start; until its agent answers again
	// (DiagnosticState).
	down    bool
	devices []*usbvmv1.Device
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
	// Passes tells what passes (passing.go); unset, nothing does. Read with
	// m.mu held: it must not take it, nor wait.
	Passes func() Passing
	// BootAdmits, when set, tells whether a keyboard present when osixia-atoll-agent
	// starts is retained (ARCHITECTURE.md 11.6.1). Unset, all.
	BootAdmits func(identity string) bool
	// FirstKeyboard permits one exception before the first opening when
	// there is no built-in keyboard. Consumed under mu on the first keyboard.
	FirstKeyboard func() bool
	// OwnKeyboard, when set and true, leaves FirstKeyboard for later: the
	// computer has a keyboard of its own one can type on for now (its lid
	// open). Read with m.mu held: it must not take it, nor wait.
	OwnKeyboard func() bool
	// OtherKeyboard, when set, tells that a keyboard elsewhere already
	// serves, which takes the exception of FirstKeyboard away: one of the
	// other side of the USB (RetainedAtStart), or one of Bluetooth. Read
	// with m.mu held: it must not take it, nor wait.
	OtherKeyboard func() bool
	// retainedAtStart tells, for OtherKeyboard, that a device retained and
	// present at the start is here (admit).
	retainedAtStart atomic.Bool
	// kept: the devices are those of the USB sockets the computer keeps on
	// our ISO, not of a VM (RunKept): their keyboards and mice alone.
	kept bool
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
	var restarts sysvm.Restarts
	// Without its guard, the VM does not start; tried again as a VM that
	// fails, the computer taking nothing back.
	for ctx.Err() == nil {
		started, err := time.Now(), m.guard()
		if err != nil {
			err = fmt.Errorf("admission guard: %w", err)
		} else {
			err = m.holdPorts()
		}
		if err == nil {
			break
		}
		log.Printf("usbvm: %v; not started", err)
		m.setDown(true)
		select {
		case <-ctx.Done():
		case <-time.After(restarts.After(started)):
		}
	}
	limited := false
	for ctx.Err() == nil {
		started := time.Now()
		if err := m.start(ctx); err != nil {
			if ctx.Err() == nil {
				log.Printf("usbvm: start: %v", err)
			}
		} else if err := m.follow(ctx); err != nil && ctx.Err() == nil {
			log.Printf("usbvm: %v; starting again", err)
		}
		m.set(false, nil)
		m.tellUPS(nil)
		m.setDown(ctx.Err() == nil)
		if m.InputsMeanwhile && !limited && !m.taken.Load() {
			limited = true
			go m.inputsMeanwhile(ctx)
		}
		// A VM that keeps failing starts again, without end, its
		// controllers never given back to the computer by themselves, on our
		// ISO as in an added session: a device cannot make it fail to reach
		// the drivers of the computer (ARCHITECTURE.md 11.6.5, « VM qui
		// échoue »).
		select {
		case <-ctx.Done():
		case <-time.After(restarts.After(started)):
		}
	}
}

// Stop confirms that libvirt no longer has an active USB VM before the
// caller may authorize the host to take back its controllers.
func (m *Manager) Stop(ctx context.Context) error {
	return sysvm.Stop(ctx, m.Virsh, m.Config.Name)
}

func (m *Manager) virsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return m.Virsh(ctx, stdin, args...)
}

func (m *Manager) tellUPS(ups *usbvmv1.Ups) {
	if m.UPS == nil || proto.Equal(m.ups, ups) {
		return
	}
	if (m.ups == nil) != (ups == nil) {
		log.Printf("usbvm: UPS followed: %t", ups != nil)
	}
	m.ups = ups
	m.UPS(ups)
}

func (m *Manager) set(connected bool, devices []*usbvmv1.Device) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A device that took the place of another between two inventories: the
	// former leaves first, with all it had.
	if connected {
		if kept := m.remaining(devices); len(kept) != len(devices) {
			m.apply(true, kept)
		}
	}
	m.apply(connected, devices)
}

// apply is one inventory; the caller holds m.mu.
func (m *Manager) apply(connected bool, devices []*usbvmv1.Device) {
	changed := !slices.EqualFunc(devices, m.devices, func(a, b *usbvmv1.Device) bool { return proto.Equal(a, b) })
	if m.Changed != nil && (changed || connected != m.connected) {
		defer m.Changed()
	}
	if m.Listed != nil && changed {
		defer m.Listed()
	}
	m.followPlugs(connected, devices)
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
	if connected {
		m.down = false
	}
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
	// The sockets the computer keeps serve keyboards and mice alone: no
	// lending, network, Bluetooth nor sound there.
	if m.kept {
		if connected {
			m.admit(devices)
			m.settlePlugs()
		}
		return
	}
	if connected {
		m.admit(devices)
		m.settlePlugs()
	}
	m.syncPassing()
	// A device unplugged from the VM leaves its environment; while the VM
	// starts again, its devices keep their sockets, where QEMU reconnects.
	for busID := range m.relays {
		// Revoke a relay that now declares a reserved function too.
		if p := m.plugs[busID]; p != nil && !p.present {
			continue
		}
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
	return sysvm.Create(ctx, m.virsh, m.Prepare, sysvm.USBAccount, DomainXML(config))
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
			// Apart: its stream may wait for the VM, the inventory does not.
			go func() {
				if err := m.GiveClock(inputCtx); err != nil && inputCtx.Err() == nil {
					log.Printf("usbvm: clock: %v", err)
				}
			}()
		},
		func(d *usbvmv1.Devices) {
			m.taken.Store(true)
			m.set(true, d.Devices)
			m.tellUPS(d.Ups)
			m.noteMemory(d.AvailableKib)
		}, nil)
}

// GiveClock gives the VM the time of the computer, on a stream of its own;
// nothing while it does not run: follow does, once its agent answers.
func (m *Manager) GiveClock(ctx context.Context) error {
	m.mu.Lock()
	cid := m.cid
	m.mu.Unlock()
	now, ok := sysvm.Clock()
	if cid == 0 || !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, sysvm.WriteTime)
	defer cancel()
	stream, err := clockDial(ctx, cid, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Clock{Clock: now}})
	if err != nil {
		return err
	}
	return stream.Close()
}

// clockDial opens the stream of GiveClock; tests replace it.
var clockDial = dialVMContext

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
	state := &agentv1.UsbVm{Connected: m.connected, LendMode: string(m.lendMode())}
	for _, r := range m.LendMemory.List() {
		state.Remembered = append(state.Remembered, &agentv1.RememberedLend{Identity: r.Identity, Name: r.Name})
	}
	for _, d := range m.Config.Devices {
		state.Reserved = append(state.Reserved, uint32(d.Vendor)<<16|uint32(d.Product))
	}
	for _, d := range m.devices {
		a := &agentv1.UsbDevice{BusId: m.ref(d.BusId), VendorId: d.VendorId, ProductId: d.ProductId, Manufacturer: d.Manufacturer,
			Product: d.Product, Serial: d.Serial, DeviceClass: d.DeviceClass}
		for _, i := range d.Interfaces {
			a.Interfaces = append(a.Interfaces, &agentv1.UsbInterface{Class: i.Class, Subclass: i.Subclass, Protocol: i.Protocol})
		}
		if r := m.relays[d.BusId]; r != nil {
			a.Environment = r.environment
			a.Streaming = r.meter != nil && r.meter.Streaming()
		}
		a.Playback, a.Capture = d.Playback, d.Capture
		a.SecurityKey = d.SecurityKey || m.seenKeys[d.BusId]
		a.Ups = d.Ups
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
