package btvm

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/publicname"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/frame"
)

// AdapterPort is the vsock port of the VM where osixia-atoll-agent brings the HCI
// packets of the adapter the USB VM holds, one stream at a time.
const AdapterPort = 3241

// The VM sends its state at least every 2 s: silent for silence, it is
// started again, without end, its starts spaced out while it keeps failing
// (sysvm.Restarts); osixia-atoll-agent says it is failing until it answers
// again (ARCHITECTURE.md 11.6.4). retry spaces the attempts to stop it. A
// command waits commandTime for its result.
const (
	silence     = 15 * time.Second
	retry       = 2 * time.Second
	commandTime = 70 * time.Second
)

// Bounds of the state the VM sends: the names come from the devices around.
const (
	maxDevices = 64
	maxName    = 248
)

var iconPattern = regexp.MustCompile(`^[a-z-]{0,32}$`)

// Manager keeps the VM running from its image while the Bluetooth is on,
// gives it the keys it keeps and the name of the computer, carries out the
// commands of the person and holds the state the VM last sent.
type Manager struct {
	// session is the account of the session set after the start.
	session sessionAccount
	Config  Config
	// Changed tells that what the VM gives changed: its state, a device,
	// a key of a code typed. It must not take the lock of the manager.
	Changed func()
	// Refuse tells whether the rules of the devices refuse the device of
	// address and icon (ARCHITECTURE.md 10.4): connected, it is
	// disconnected, and it is not connected again when the VM starts. Set
	// before Run.
	Refuse func(address, icon string) bool
	Locked func() bool
	// Used, when set, is told, in its own goroutine, of a keyboard or a
	// mouse paired that reaches the host for the first time since it
	// connected: its address, its name, whether a keyboard; osixia-atoll-agent
	// retains it (internal/retained).
	Used func(address, name string, keyboard bool)
	// Store keeps the keys and whether the Bluetooth is on; in memory only
	// with an empty path.
	Store Store
	// Virsh drives libvirt; sysvm.Virsh by default.
	Virsh func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	// Prepare publishes the account of the VM before each start
	// (sysvm.Create): without it, the VM does not start.
	Prepare func(context.Context, sysvm.Account) error

	// saving follows the states kept in the background, for the tests to
	// wait for them.
	saving sync.WaitGroup

	mu      sync.Mutex
	loaded  bool
	enabled bool
	// forbidden: the policy imposes the Bluetooth off (SetForbidden); the
	// choice of the person, enabled, is kept for the day it allows it.
	forbidden bool
	// adapter: the USB VM holds an adapter for it (SetAdapter); without
	// one, the VM does not run.
	adapter bool
	// USB relays wait for the current setup, sharing one lifetime until
	// the VM disconnects or access to the adapter is revoked.
	adapterReady chan struct{}
	adapterLive  context.Context
	adapterStop  context.CancelFunc
	keys         *btvmv1.Keys
	name         string
	// connected are the devices connected when the VM last ran
	// (btvmv1.Kept); reconnected tells that this run of the VM connected
	// them again, after which the list follows the devices.
	connected   []string
	reconnected bool
	// personal tells that the running VM knows, or may have paired, devices
	// of the person whose space is open. renew tells that it starts again
	// for another part of the person (Reload): until then nothing it says
	// counts, and it gets nothing.
	personal, renew bool
	// returning follows the keyboards and mice a start again cut, nil
	// without any (returning.go).
	returning *returning
	// wake tells Run that the Bluetooth was turned on or off.
	wake chan struct{}
	// cid is the vsock address of the running VM, 0 while it does not run.
	cid    uint32
	status *btvmv1.Status
	// failed tells that the VM stopped, fell silent or did not start, and
	// has not answered since: it starts again.
	failed bool
	// conn is the port of the running VM, where Setup and commands go;
	// write serialises them. generation is the last Setup sent.
	conn           net.Conn
	write          sync.Mutex
	generation     uint64
	nextID         uint64
	revokedThrough uint64
	waiting        map[uint64]chan btvmv1.Error
	// audio holds the sockets of the sound, by AudioKey.
	audio map[string]*audioRelay
	// The keyboards and mice of the devices (input.go): their input devices
	// by the identifier the VM gives, the keyboards accepted (kept) or
	// refused, the codes of those that wait, the stream of the running VM,
	// inputWrite serialising the lights sent on it.
	inputs            map[uint32]*btInput
	acceptedKeyboards []string
	refusedKeyboards  map[string]bool
	codes             map[string]*usbvm.KeyboardCode
	inputStream       *os.File
	inputWrite        sync.Mutex
	// newInput creates the input device of the host; usbvm.NewVirtualInput
	// but in the tests.
	newInput func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (usbvm.Replayer, error)
	// refusing are the devices being disconnected because refused.
	refusing map[string]bool
	// checking tells that a check of the devices connected runs.
	checking bool
}

// load reads what was kept, once. The caller holds m.mu.
func (m *Manager) load() {
	if m.loaded {
		return
	}
	m.loaded = true
	kept, err := m.Store.load()
	if err != nil {
		log.Printf("btvm: kept state: %v", err)
	}
	m.enabled, m.keys, m.connected = !kept.Off, kept.Keys, kept.Connected
	for _, a := range kept.AcceptedKeyboards {
		if ValidAddress(a) && !slices.Contains(m.acceptedKeyboards, a) {
			m.acceptedKeyboards = append(m.acceptedKeyboards, a)
		}
	}
	m.waiting = map[uint64]chan btvmv1.Error{}
	m.wake = make(chan struct{}, 1)
}

// State is what osixia-atoll-agent tells of the Bluetooth: whether it is on, its
// VM running and ready, failing until it answers again, and what BlueZ
// sees.
type State struct {
	// Forbidden: the policy imposes the Bluetooth off; Enabled is then
	// false, whatever the person chose.
	Enabled, Ready, Failed, Forbidden bool
	// Adapter: the USB VM holds an adapter for it.
	Adapter bool
	Status  *btvmv1.Status
	// Returning: the keyboards and mice cut for another person, not back yet.
	Returning Returning
}

// State returns a copy of the state.
func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.load()
	s := State{Enabled: m.enabled && !m.forbidden, Failed: m.failed && m.enabled && !m.forbidden && m.adapter, Forbidden: m.forbidden, Adapter: m.adapter, Returning: m.returningLocked()}
	if m.status != nil {
		s.Ready = m.status.Ready && m.status.Adapter
		s.Status = proto.Clone(m.status).(*btvmv1.Status)
	}
	return s
}

// SetEnabled turns the Bluetooth on or off: its VM starts or stops.
func (m *Manager) SetEnabled(on bool) error {
	m.mu.Lock()
	m.load()
	if on && m.forbidden {
		m.mu.Unlock()
		return ErrForbidden
	}
	changed := m.enabled != on
	m.enabled = on
	m.syncAdapterLocked()
	if !on {
		m.stopReturningLocked()
		m.revokeLocked()
	}
	kept, store := m.kept(), m.Store
	m.mu.Unlock()
	if !changed {
		return nil
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return store.save(kept)
}

// ErrForbidden refuses turning the Bluetooth on where the policy imposes it
// off.
var ErrForbidden = errors.New("Le Bluetooth n’est pas autorisé sur cet ordinateur.")

// SetForbidden applies the policy: forbidden, the VM stops at once and does
// not start again, the adapter staying with the USB VM; allowed again, the
// Bluetooth comes back as the person left it.
func (m *Manager) SetForbidden(forbidden bool) {
	m.mu.Lock()
	m.load()
	changed := m.forbidden != forbidden
	m.forbidden = forbidden
	m.syncAdapterLocked()
	if forbidden {
		m.stopReturningLocked()
		m.revokeLocked()
	}
	m.mu.Unlock()
	if !changed {
		return
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	if m.Changed != nil {
		m.Changed()
	}
}

// stopWhenOff ends run, the VM running, once the Bluetooth is turned off or
// the VM starts again for another person (renew), at once, or once its adapter went, AdapterGrace after unless it came back.
func (m *Manager) stopWhenOff(run context.Context, stop context.CancelFunc, wake <-chan struct{}) {
	var gone <-chan time.Time
	for {
		expired := false
		select {
		case <-run.Done():
			return
		case <-wake:
		case <-gone:
			expired = true
		}
		m.mu.Lock()
		off, adapter := !m.enabled || m.forbidden || m.renew, m.adapter
		m.mu.Unlock()
		switch {
		case off:
			stop()
			return
		case adapter:
			gone = nil
		case expired:
			stop()
			return
		case gone == nil:
			gone = time.After(AdapterGrace)
		}
	}
}

// AdapterGrace is how long the VM keeps running once its adapter went: the
// USB VM starting again, or an adapter plugged out and in, does not start
// it anew.
var AdapterGrace = 30 * time.Second

// SetAdapter tells whether the USB VM holds an adapter for the Bluetooth:
// without one, the VM does not start, or stops AdapterGrace after it went
// (usbvm.BluetoothDriver). It must not wait: the USB VM calls it
// under its lock.
func (m *Manager) SetAdapter(held bool) {
	m.mu.Lock()
	m.load()
	changed := m.adapter != held
	m.adapter = held
	m.syncAdapterLocked()
	m.mu.Unlock()
	if !changed {
		return
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	if m.Changed != nil {
		m.Changed()
	}
}

// Set gives the name the devices around see (publicname.Bluetooth), now if
// the VM runs, at each start otherwise.
func (m *Manager) Set(name string) {
	m.mu.Lock()
	m.load()
	m.name = publicname.Bluetooth(name)
	m.mu.Unlock()
	if err := m.sendSetup(); err != nil && !errors.Is(err, errNotRunning) {
		log.Printf("btvm: name: %v", err)
	}
}

var errNotRunning = errors.New("Bluetooth VM not running")

// Run keeps the VM running while the Bluetooth is on with an adapter, until
// ctx ends, then destroys it. Each start begins again from the image.
func (m *Manager) Run(ctx context.Context) {
	if m.Virsh == nil {
		m.Virsh = sysvm.Virsh
	}
	m.mu.Lock()
	m.load()
	wake := m.wake
	m.mu.Unlock()
	defer m.Virsh(context.WithoutCancel(ctx), nil, "destroy", m.Config.Name)
	var restarts sysvm.Restarts
	for sysvm.AwaitNeed(ctx, m.Virsh, m.Config.Name, wake, func(_ bool) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !m.enabled || m.forbidden || !m.adapter {
			restarts.Reset()
			m.failed = false
			return false
		}
		return true
	}) {
		started := time.Now()
		runCtx, stop := context.WithCancel(ctx)
		var watcher sync.WaitGroup
		watcher.Go(func() { m.stopWhenOff(runCtx, stop, wake) })
		// The keyboards and mice of its devices, while it runs.
		go m.relayInput(runCtx)
		if err := m.start(runCtx); err != nil {
			if runCtx.Err() == nil {
				log.Printf("btvm: start: %v", err)
			}
		} else if err := m.follow(runCtx); err != nil && runCtx.Err() == nil {
			log.Printf("btvm: %v; starting again", err)
		}
		turnedOff := runCtx.Err() != nil && ctx.Err() == nil
		stop()
		watcher.Wait() // Only one reader of wake, even across a restart.
		renewed := m.disconnected()
		if turnedOff {
			if renewed {
				log.Print("btvm: starting again, the devices of the person changed")
			} else {
				log.Print("btvm: Bluetooth turned off, or without adapter")
			}
			continue
		}
		if ctx.Err() != nil {
			continue
		}
		// Failing, said until it answers again; started again without end,
		// as every system VM (ARCHITECTURE.md 11.6.5, « VM qui échoue »).
		m.mu.Lock()
		told := m.failed
		m.failed = true
		m.mu.Unlock()
		if !told && m.Changed != nil {
			m.Changed()
		}
		select {
		case <-ctx.Done():
		case <-time.After(restarts.After(started)):
		}
	}
}

// disconnected forgets the running VM; the commands waiting fail. It tells
// whether the VM was to start again for another person.
func (m *Manager) disconnected() (renewed bool) {
	m.mu.Lock()
	renewed = m.renew
	changed := m.status != nil
	m.cid, m.status, m.conn = 0, nil, nil
	m.personal, m.renew = false, false
	m.syncAdapterLocked()
	m.reconnected = false
	m.closeAudio()
	for id, w := range m.waiting {
		w <- btvmv1.Error_ERROR_FAILED
		delete(m.waiting, id)
	}
	m.mu.Unlock()
	if changed && m.Changed != nil {
		m.Changed()
	}
	return renewed
}

// start creates the VM from its configuration, after destroying a previous
// one. The domain is transient: libvirt forgets it once the VM stops.
func (m *Manager) start(ctx context.Context) error {
	if err := sysvm.VerifyImage(m.Config.Kernel, m.Config.Initramfs); err != nil {
		return err
	}
	_, _ = m.Virsh(ctx, nil, "destroy", m.Config.Name)
	return sysvm.Create(ctx, m.Virsh, m.Prepare, sysvm.BluetoothAccount, DomainXML(m.Config))
}

// follow connects to the port of the running VM, gives it its Setup and
// reads its messages until the connection fails, the VM falls silent or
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
	cid, err := vsockCID(definition)
	if err != nil {
		return err
	}
	var conn net.Conn
	for deadline := time.Now().Add(silence); ; {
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
	m.mu.Lock()
	m.conn = conn
	m.mu.Unlock()
	if err := m.GiveClock(ctx); err != nil {
		return err
	}
	if err := m.sendSetup(); err != nil {
		return err
	}
	return Read(deadlineReader{conn},
		func(h *btvmv1.Hello) { log.Printf("btvm: agent started on kernel %s", h.Kernel) },
		func(s *btvmv1.Status) {
			m.mu.Lock()
			if m.renew {
				m.mu.Unlock()
				return
			}
			differs := m.status == nil || !proto.Equal(m.status, s)
			changed := m.status == nil || m.status.Ready != s.Ready || m.status.Adapter != s.Adapter
			differs = differs || m.failed
			m.cid, m.status, m.failed = cid, s, false
			m.syncAdapterLocked()
			m.syncAudio(s)
			m.followConnected(s)
			m.mu.Unlock()
			m.checkRefused(s)
			if differs && m.Changed != nil {
				m.Changed()
			}
			if changed {
				log.Printf("btvm: ready %t, adapter %t", s.Ready, s.Adapter)
			}
		},
		m.result, m.keep)
}

// GiveClock gives the VM the time of the computer; nothing while it is not
// connected: follow does, first.
func (m *Manager) GiveClock(context.Context) error {
	m.mu.Lock()
	conn := m.conn
	m.mu.Unlock()
	now, ok := sysvm.Clock()
	if conn == nil || !ok {
		return nil
	}
	return m.send(conn, &btvmv1.HostMessage{Body: &btvmv1.HostMessage_Clock{Clock: now}})
}

// sendSetup gives the VM the keys kept and the name.
func (m *Manager) sendSetup() error {
	m.mu.Lock()
	conn := m.conn
	if m.renew {
		conn = nil
	}
	m.generation++
	setup := &btvmv1.Setup{Generation: m.generation, Name: m.name}
	if m.keys != nil {
		setup.Address, setup.Stored = m.keys.Address, m.keys.Stored
		m.personal = m.personal || conn != nil && hasPersonal(m.keys)
	}
	m.mu.Unlock()
	if conn == nil {
		return errNotRunning
	}
	return m.send(conn, &btvmv1.HostMessage{Body: &btvmv1.HostMessage_Setup{Setup: setup}})
}

func (m *Manager) send(conn net.Conn, msg *btvmv1.HostMessage) error {
	m.write.Lock()
	defer m.write.Unlock()
	// Serialize the last permission check with Revoke. This also covers
	// reconnection requests generated inside the manager.
	if c := msg.GetCommand(); c != nil && startsBluetooth(c) && m.revoked(c.Id) {
		return errNotRunning
	}
	_ = conn.SetWriteDeadline(time.Now().Add(silence))
	return frame.Write(conn, msg, MaxFrame)
}

// result gives a result to the command waiting for it.
func (m *Manager) result(r *btvmv1.Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if w, ok := m.waiting[r.Id]; ok {
		w <- r.Error
		delete(m.waiting, r.Id)
	}
}

// keep keeps the keys the VM sent, checked by Read, all of them for its
// adapter.
func (m *Manager) keep(k *btvmv1.Keys) {
	m.mu.Lock()
	if m.renew {
		m.mu.Unlock()
		return
	}
	// Never import new keys from a pairing crossing the lock. A key
	// removed meanwhile still loses its keyboard approval.
	if m.locked() {
		if m.keys == nil || k.Address != m.keys.Address {
			m.mu.Unlock()
			return
		}
		allowed := &btvmv1.Keys{Address: k.Address}
		for _, old := range m.keys.Stored {
			if slices.ContainsFunc(k.Stored, func(current *btvmv1.Stored) bool { return proto.Equal(old, current) }) {
				allowed.Stored = append(allowed.Stored, old)
			}
		}
		k = allowed
	}
	m.personal = m.personal || hasPersonal(k)
	changed := m.keys == nil || !proto.Equal(m.keys, k)
	if changed {
		m.keys = k
	}
	// A keyboard no longer paired loses its answer: paired again, by
	// itself or by another device that takes its address, it waits for the
	// person again. A VM that says so wrongly only has a keyboard asked
	// again.
	for _, a := range m.answeredKeyboards() {
		if !slices.ContainsFunc(k.Stored, func(s *btvmv1.Stored) bool { return s.Address == a }) {
			changed = m.forgetKeyboard(a) || changed
		}
	}
	kept, store := m.kept(), m.Store
	m.mu.Unlock()
	if changed {
		log.Printf("btvm: %d paired device(s) kept", len(k.Stored))
		if err := store.save(kept); err != nil {
			log.Printf("btvm: keep keys: %v", err)
		}
	}
}

// Command carries out a command in the VM and returns its result.
func (m *Manager) Command(ctx context.Context, c *btvmv1.Command) (btvmv1.Error, error) {
	m.mu.Lock()
	m.load()
	conn := m.conn
	ready := m.status != nil && m.status.Ready && m.status.Adapter
	if conn == nil || !ready {
		m.mu.Unlock()
		return 0, errNotRunning
	}
	if _, ok := c.Action.(*btvmv1.Command_Pair); ok {
		// Paired or not, the VM may say so later, to the next person.
		m.personal = true
	}
	m.nextID++
	c.Id = m.nextID
	w := make(chan btvmv1.Error, 1)
	m.waiting[c.Id] = w
	m.mu.Unlock()
	if err := m.send(conn, &btvmv1.HostMessage{Body: &btvmv1.HostMessage_Command{Command: c}}); err != nil {
		m.forget(c.Id)
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, commandTime)
	defer cancel()
	select {
	case e := <-w:
		if startsBluetooth(c) && m.revoked(c.Id) {
			return btvmv1.Error_ERROR_REJECTED, nil
		}
		if address, ok := c.Action.(*btvmv1.Command_Disconnect); ok && e == btvmv1.Error_ERROR_UNSPECIFIED {
			m.mu.Lock()
			m.notReturningLocked(address.Disconnect)
			m.mu.Unlock()
		}
		if address, ok := c.Action.(*btvmv1.Command_Forget); ok && e == btvmv1.Error_ERROR_UNSPECIFIED {
			m.mu.Lock()
			forgotten := m.forgetKeyboard(address.Forget)
			m.notReturningLocked(address.Forget)
			kept, store := m.kept(), m.Store
			m.mu.Unlock()
			if forgotten {
				if err := store.save(kept); err != nil {
					log.Printf("btvm: forget keyboard: %v", err)
				}
			}
		}
		return e, nil
	case <-ctx.Done():
		m.forget(c.Id)
		return 0, ctx.Err()
	}
}

func (m *Manager) forget(id uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.waiting, id)
}

// Read reads the messages of the VM from r: a hello first, then states,
// results and keys, until r fails or a message is invalid, which ends the
// connection.
func Read(r io.Reader, hello func(*btvmv1.Hello), status func(*btvmv1.Status), result func(*btvmv1.Result), keys func(*btvmv1.Keys)) error {
	first := true
	for {
		var m btvmv1.VmMessage
		if err := frame.Read(r, &m, MaxFrame, nil); err != nil {
			return err
		}
		if _, ok := m.Body.(*btvmv1.VmMessage_Hello); !ok && first {
			return errors.New("message before hello")
		}
		switch body := m.Body.(type) {
		case *btvmv1.VmMessage_Hello:
			if !first {
				return errors.New("second hello")
			}
			if !text(body.Hello.Kernel, 64) {
				return errors.New("hello: kernel release")
			}
			hello(body.Hello)
		case *btvmv1.VmMessage_Status:
			if err := checkStatus(body.Status); err != nil {
				return fmt.Errorf("status: %w", err)
			}
			status(body.Status)
		case *btvmv1.VmMessage_Result:
			if _, ok := btvmv1.Error_name[int32(body.Result.Error)]; !ok {
				return errors.New("result: error")
			}
			result(body.Result)
		case *btvmv1.VmMessage_Keys:
			if err := checkKeys(body.Keys); err != nil {
				return err
			}
			keys(body.Keys)
		default:
			return errors.New("unknown message")
		}
		first = false
	}
}

// text tells a text the VM may send: valid UTF-8, no control character,
// bounded.
func text(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// checkStatus checks the state the VM sends.
func checkStatus(s *btvmv1.Status) error {
	if s.Address != "" && !ValidAddress(s.Address) {
		return errors.New("adapter address")
	}
	if len(s.Devices) > maxDevices {
		return errors.New("too many devices")
	}
	seen := map[string]bool{}
	for _, d := range s.Devices {
		if !ValidAddress(d.Address) || seen[d.Address] {
			return errors.New("device address")
		}
		seen[d.Address] = true
		// A code to show: digits only, its typed digits within it.
		if d.PairingCode != "" && (!pairingCode.MatchString(d.PairingCode) || int(d.PairingEntered) > len(d.PairingCode)) {
			return fmt.Errorf("device %s: pairing code", d.Address)
		}
		// A code to compare: six digits, nothing typed.
		if d.PairingConfirm && (len(d.PairingCode) != 6 || d.PairingEntered != 0) {
			return fmt.Errorf("device %s: code to compare", d.Address)
		}
		if !text(d.Name, maxName) || !iconPattern.MatchString(d.Icon) || d.Rssi < -127 || d.Rssi > 20 {
			return fmt.Errorf("device %s", d.Address)
		}
	}
	return nil
}

// deadlineReader fails a read that waits longer than silence.
type deadlineReader struct{ conn net.Conn }

func (r deadlineReader) Read(b []byte) (int, error) {
	_ = r.conn.SetReadDeadline(time.Now().Add(silence))
	return r.conn.Read(b)
}

// DialAdapter opens the stream of the adapter to the VM, where its agent
// makes it a virtual adapter BlueZ drives; an error while the VM does not
// run, BlueZ is not ready, or the keys are not in place yet: BlueZ reads
// them when the adapter appears.
func (m *Manager) DialAdapter() (*os.File, error) {
	m.mu.Lock()
	ready := m.adapterReadyLocked()
	m.mu.Unlock()
	if !ready {
		return nil, errors.New("Bluetooth VM not ready")
	}
	return m.dial(AdapterPort)
}

// dial opens a stream to a vsock port of the running VM.
func (m *Manager) dial(port uint32) (*os.File, error) {
	m.mu.Lock()
	cid := m.cid
	m.mu.Unlock()
	if cid == 0 {
		return nil, errNotRunning
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: port}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Non-blocking, the stream goes through the poller of Go: closing it
	// ends a read in progress.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "vsock"), nil
}

// vsockCID finds, in the live definition of the VM, the vsock address
// libvirt gave it.
func vsockCID(definition []byte) (uint32, error) {
	var d struct {
		CID struct {
			Address uint32 `xml:"address,attr"`
		} `xml:"devices>vsock>cid"`
	}
	if err := xml.Unmarshal(definition, &d); err != nil {
		return 0, err
	}
	if d.CID.Address < 3 {
		return 0, fmt.Errorf("no vsock address")
	}
	return d.CID.Address, nil
}

// kept is what osixia-atoll-agent keeps for the VM. The caller holds m.mu.
func (m *Manager) kept() *btvmv1.Kept {
	return &btvmv1.Kept{Off: !m.enabled, Keys: m.keys, Connected: slices.Clone(m.connected), AcceptedKeyboards: slices.Clone(m.acceptedKeyboards)}
}

// followConnected connects again, once per start of the VM, the devices
// connected when it last ran, as a computer finds its headset again; then
// keeps the list of the devices connected, for the next start. A device
// that does not answer, off or away, is left: it comes back by itself or
// by a click. The caller holds m.mu.
func (m *Manager) followConnected(s *btvmv1.Status) {
	if !s.Ready || !s.Adapter || s.Setup != m.generation {
		return
	}
	if !m.reconnected {
		m.reconnected = true
		addresses, conn := slices.Clone(m.connected), m.conn
		if len(addresses) > 0 {
			go func() {
				for _, a := range addresses {
					// Those of a VM since started again are not for the next.
					m.mu.Lock()
					gone := m.conn != conn || m.renew
					m.mu.Unlock()
					if gone {
						return
					}
					if m.refused(a, s) {
						continue
					}
					if e, err := m.Command(context.Background(), &btvmv1.Command{Action: &btvmv1.Command_Connect{Connect: a}}); err != nil || e != btvmv1.Error_ERROR_UNSPECIFIED {
						log.Printf("btvm: %s not connected again: %v %v", a, e, err)
					}
				}
			}()
		}
		return
	}
	var connected []string
	for _, d := range s.Devices {
		if d.Paired && d.Connected {
			connected = append(connected, d.Address)
		}
	}
	slices.Sort(connected)
	if slices.Equal(connected, m.connected) {
		return
	}
	m.connected = connected
	// Rare, and small: written at once, in order.
	if err := m.Store.save(m.kept()); err != nil {
		log.Printf("btvm: keep the devices connected: %v", err)
	}
}

// pairingCode is a code a device asks the person to type while it pairs.
var pairingCode = regexp.MustCompile(`^[0-9]{1,16}$`)

// refused tells whether the rules refuse the device address of s.
func (m *Manager) refused(address string, s *btvmv1.Status) bool {
	if m.Refuse == nil {
		return false
	}
	return m.Refuse(address, iconOf(address, s))
}

// iconOf is the icon of the device address in s, empty when unknown.
func iconOf(address string, s *btvmv1.Status) string {
	icon := ""
	for _, d := range s.GetDevices() {
		if d.Address == address {
			icon = d.Icon
		}
	}
	return icon
}

// deviceDecision is what the audit line of a decision says of a device of
// icon: its kind alone, a Bluetooth device declaring no serial number.
func deviceDecision(icon, decision, reason string) mdmjournal.DeviceDecision {
	return mdmjournal.DeviceDecision{Bus: devices.BusBluetooth, Kind: devices.BluetoothKind(icon),
		Target: mdmjournal.TargetComputer, Decision: decision, Reason: reason}
}

// refuseConnected disconnects the devices connected that the rules refuse,
// as soon as the VM tells they are, one command at a time for each: a
// device paired before its kind was turned off may connect again by
// itself. Each time goes to the audit journal, grouped while it insists
// (ARCHITECTURE.md 13.2). The caller does not hold m.mu.
func (m *Manager) refuseConnected(s *btvmv1.Status) {
	if m.Refuse == nil || !s.Ready {
		return
	}
	for _, d := range s.Devices {
		if !d.Connected || !m.Refuse(d.Address, d.Icon) {
			continue
		}
		m.mu.Lock()
		if m.refusing[d.Address] {
			m.mu.Unlock()
			continue
		}
		if m.refusing == nil {
			m.refusing = map[string]bool{}
		}
		m.refusing[d.Address] = true
		m.mu.Unlock()
		mdmjournal.LogDeviceRepeated(deviceDecision(d.Icon, mdmjournal.DeviceRefused, mdmjournal.ReasonRules))
		go func(address string) {
			e, err := m.Command(context.Background(), &btvmv1.Command{Action: &btvmv1.Command_Disconnect{Disconnect: address}})
			if err != nil || e != btvmv1.Error_ERROR_UNSPECIFIED {
				log.Printf("btvm: refused %s not disconnected: %v %v", address, e, err)
			} else {
				log.Printf("btvm: refused %s disconnected", address)
			}
			m.mu.Lock()
			delete(m.refusing, address)
			m.mu.Unlock()
		}(d.Address)
	}
}

// checkRefused checks the devices connected aside, one check at a time, so
// that the rules, which may wait for a request of the interface, never hold
// up the state of the VM; a state that comes meanwhile is checked by the
// next. The caller does not hold m.mu.
func (m *Manager) checkRefused(s *btvmv1.Status) {
	if m.Refuse == nil {
		return
	}
	m.mu.Lock()
	if m.checking {
		m.mu.Unlock()
		return
	}
	m.checking = true
	m.mu.Unlock()
	go func() {
		m.refuseConnected(s)
		m.mu.Lock()
		m.checking = false
		m.mu.Unlock()
	}()
}

// Recheck revokes local input and sound without relying on VM cooperation.
// Callers must release their policy lock before taking the manager lock.
func (m *Manager) Recheck() { m.mu.Lock(); defer m.mu.Unlock(); m.revokeLocked() }
func (m *Manager) revokeLocked() {
	for _, in := range m.inputs {
		if m.forbidden || m.loaded && !m.enabled || m.refused(in.address, m.status) {
			in.close()
		}
	}
	m.syncAudio(m.status)
}
