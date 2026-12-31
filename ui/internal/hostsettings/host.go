// Package hostsettings reads and changes the real network and peripherals of
// the host: NetworkManager and BlueZ on the system bus, USB devices in sysfs.
//
// Two parts stay simulated until their components exist: the tunnels, which
// come from an MDM policy, and the attribution of devices to VMs, except the
// USB devices when the VMs are driven (Passthrough). The device policy is a
// fixed prototype policy (see policy).
package hostsettings

import (
	"cmp"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/devices"

	"context"
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	catalog "github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/kernelevent"
	"github.com/osixia/atoll/ui/internal/settings"
)

const (
	// usbPoll reads the USB devices again when the kernel does not tell
	// them plugged in (followUSB).
	usbPoll       = 2 * time.Second
	refreshPeriod = 30 * time.Second
	retryPeriod   = 10 * time.Second
	usbSettle     = 300 * time.Millisecond
	radioBatch    = 100 * time.Millisecond
	// scanFor bounds a search for Wi-Fi networks.
	scanFor     = 15 * time.Second
	callTimeout = 60 * time.Second

	busUnavailable = "Services réseau et Bluetooth du poste indisponibles."
)

// environments are the islets of this computer, by identifier, read when
// needed: the islets imported after the start too (catalog.SetImported).
// Without the agent, all are simulated as running for the peripherals. The
// devices name an islet by its identifier, never by its name, which changes
// (ARCHITECTURE.md 10.4).
func environments() []string { return catalog.IDs() }

var _ settings.Backend = (*Host)(nil)

// Passthrough gives the USB devices of the host to the VMs of the
// environments, named by their identifier in the catalog. Without it, the attribution is
// simulated: the devices stay on the host. A Bluetooth device stays on the
// host, which routes the sound of a headset given to an environment
// (environments.Sound).
type Passthrough interface {
	// Running lists the environments whose VM runs or is paused.
	Running() []string
	// Holders gives the environment of each USB device given to a VM.
	Holders() map[settings.USBAddress]string
	AttachUSB(environment string, a settings.USBAddress) error
	DetachUSB(environment string, a settings.USBAddress) error
}

// Host is the real settings backend.
type Host struct {
	usbRoot string
	// Passthrough drives the USB attribution; set before Run.
	Passthrough Passthrough
	// USBVM lists the devices of the USB system VM, nil without one; set
	// before Run.
	USBVM func() USBVM
	// NetworkVM gives the state of the cards of the network system VM, nil
	// while the host keeps them, and Cards changes them (cards.go); set
	// before Run.
	NetworkVM func() *agentv1.NetworkVm
	Cards     Cards
	// Pairing tells osixia-atoll-agent, pairing agent of BlueZ while the
	// host keeps its Bluetooth, the pairing the person starts and ends.
	Pairing HostPairing
	// HostWifi gives the Wi-Fi networks in range that osixia-atoll-agent
	// keeps NetworkManager of the host from joining (ARCHITECTURE.md
	// 11.6.5): shown not allowed, and not joined.
	HostWifi func() []*agentv1.HostWifi
	// fido notes, by device, where the security keys of the computer are
	// plugged: their FIDO function is no longer read once an islet has them.
	// Under mu.
	fido map[string]settings.USBAddress
	// usbWake asks for a reading of the USB devices (WakeUSB).
	usbWake chan struct{}
	// KeepLast keeps, by identity, the islet a device last served, by
	// identifier, or
	// forgets it with an empty env, for it to go back there after a
	// restart (preferences.DeviceLast); set before Run, with RememberLast.
	KeepLast func(identity, env string)
	// BluetoothVM and Radio are the Bluetooth of the Bluetooth system VM
	// (radio.go), nil while the host keeps BlueZ.
	BluetoothVM func() *agentv1.BluetoothVm
	Radio       Radio
	// PortalCheck is the captive portal test of the policy; set before Run.
	PortalCheck settings.PortalCheck
	// AgentPortal gives the test the agent decided, and whether it answers:
	// then it replaces PortalCheck.
	AgentPortal func() (settings.PortalCheck, bool)
	// reconciled is true once the attribution was read from the VMs: the
	// devices present at the start stay where they are.
	reconciled bool
	// wasRunning is the environments running at the last reading of the
	// VMs (Reconcile), nil before the first: those not in it just started.
	wasRunning []string
	changed    func()

	mu sync.Mutex
	// Attribution and permission changes must not cross: a revoked camera
	// cannot finish attaching after Harden has removed its live access.
	attribution sync.Mutex
	conn        *dbus.Conn
	net         network
	netErr      string
	bt          bluetooth
	btErr       string
	usb         []item
	usbErr      string
	present     map[string]bool                // devices present at the last scan
	addresses   map[string]settings.USBAddress // USB devices present, by ID
	attached    map[string]string              // device ID → islet identifier, simulated
	ignored     map[string]bool                // device ID → left on the computer by the person, while present
	last        map[string]string              // declared identity → islet identifier of last use
	borrowed    map[string]string              // device ID → islet identifier it was taken from for a while (BorrowDevice)
	// holdStorage: until then, a key plugged in stays on the computer, where
	// the person looks for a file on it (HoldStorage).
	holdStorage time.Time
	stopScan    *time.Timer
	bars        map[string]int // signal group of each Wi-Fi network last shown
	btBars      map[string]int // last known signal group of each Bluetooth device
	// refused holds the Wi-Fi networks whose password NetworkManager
	// refused, until they connect or the user types a new one.
	refused map[string]bool
	// radioSeen is the devices of the Bluetooth VM connected at the last
	// look (radioConnected).
	radioSeen string
	// hard is what the user hardens of the device policy.
	hard settings.Hardening
	// probe is the last captive portal test of the host (portal.go).
	probe probe
	// scan is the search for Wi-Fi networks in progress: it ends when the
	// device finds them again, or at the latest at until.
	scan struct {
		since int64
		until time.Time
	}
}

func New() *Host {
	return &Host{usbRoot: usbRoot, netErr: "Lecture du réseau…", present: map[string]bool{},
		attached: map[string]string{}, ignored: map[string]bool{}, last: map[string]string{}, borrowed: map[string]string{}, bars: map[string]int{}, refused: map[string]bool{}}
}

// Run follows NetworkManager, BlueZ and the USB devices until ctx ends.
func (h *Host) Run(ctx context.Context, changed func()) {
	h.mu.Lock()
	h.changed = changed
	if h.usbWake == nil {
		h.usbWake = make(chan struct{}, 1)
	}
	wake := h.usbWake
	h.mu.Unlock()
	// The USB devices plugged in come by the events of the kernel, those of
	// the VMs by the agent (WakeUSB), the code typed on a keyboard of the
	// USB VM included: no reading every 2 s, nor every 250 ms while it is
	// typed.
	usb := make(chan struct{}, 1)
	lost := make(chan struct{})
	go func() {
		kernelevent.Watch(ctx, isUSB, func() {
			select {
			case usb <- struct{}{}:
			default:
			}
		})
		close(lost)
	}()
	for ctx.Err() == nil {
		h.follow(ctx, changed, usb, wake, lost)
		if ctx.Err() != nil {
			return
		}
		h.mu.Lock()
		h.netErr, h.btErr = busUnavailable, busUnavailable
		h.net, h.bt = network{}, bluetooth{}
		h.mu.Unlock()
		changed()
		select {
		case <-ctx.Done():
		case <-time.After(retryPeriod):
		}
	}
}

func (h *Host) follow(ctx context.Context, changed func(), usb, wake, lost <-chan struct{}) {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return
	}
	defer conn.Close()
	signals := make(chan *dbus.Signal, 64)
	conn.Signal(signals)
	for _, sender := range []string{nmName, bluezName} {
		if conn.AddMatchSignal(dbus.WithMatchSender(sender)) != nil ||
			conn.AddMatchSignal(dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, sender)) != nil {
			return
		}
	}
	// Without the agent, a refused password goes unnoticed, or to a dialog
	// of the desktop; the rest still works.
	if err := h.register(conn, changed); err != nil {
		log.Printf("hostsettings: NetworkManager secret agent: %v", err)
	}
	h.mu.Lock()
	h.conn = conn
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.conn = nil
		h.mu.Unlock()
	}()
	// poll reads the USB devices only once the events of the kernel are
	// lost; settle lets the burst of events of a plug pass.
	poll := time.NewTicker(usbPoll)
	poll.Stop()
	defer poll.Stop()
	settle := time.NewTimer(time.Hour)
	settle.Stop()
	defer settle.Stop()
	full := time.NewTicker(refreshPeriod)
	defer full.Stop()
	h.refresh(conn, changed, readAll)
	var pending refreshParts
	var radio <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case signal, ok := <-signals:
			if !ok {
				return
			}
			// Start at the first signal. Later signals join the batch
			// without postponing it or blocking a USB wake.
			if radio == nil {
				radio = time.After(radioBatch)
			}
			pending |= signalParts(signal)
		case <-radio:
			h.refresh(conn, changed, pending)
			pending, radio = 0, nil
		case <-usb:
			settle.Reset(usbSettle)
		case <-settle.C:
			h.refreshUSB(changed)
		case <-wake:
			h.refreshUSB(changed)
		case <-lost:
			lost = nil
			if ctx.Err() == nil {
				log.Printf("hostsettings: USB devices plugged in no longer followed, read every %v", usbPoll)
				poll.Reset(usbPoll)
			}
		case <-poll.C:
			h.refreshUSB(changed)
		case <-full.C:
			h.refresh(conn, changed, readAll)
			pending, radio = 0, nil
		}
	}
}

type refreshParts uint8

const (
	readNM refreshParts = 1 << iota
	readBlueZ
	readUSB
	readAll = readNM | readBlueZ | readUSB
)

// The bus delivers unique sender names. Paths identify the two services
// subscribed above, except for owner changes and BlueZ's root object manager.
func signalParts(signal *dbus.Signal) refreshParts {
	if signal.Name == "org.freedesktop.DBus.NameOwnerChanged" && len(signal.Body) > 0 {
		switch signal.Body[0] {
		case nmName:
			return readNM
		case bluezName:
			return readBlueZ
		}
	}
	path := string(signal.Path)
	switch {
	case path == nmPath || strings.HasPrefix(path, nmPath+"/"):
		return readNM
	case path == "/org/bluez" || strings.HasPrefix(path, "/org/bluez/") ||
		path == "/" && strings.HasPrefix(signal.Name, objectManager+"."):
		return readBlueZ
	default:
		// Unknown signal: keep both reports fresh. USB has its own events.
		return readNM | readBlueZ
	}
}

// refresh reads only the sources that changed. Startup and the periodic
// recovery pass still read and reconcile all three together.
func (h *Host) refresh(conn *dbus.Conn, changed func(), parts refreshParts) {
	var before settings.Snapshot
	if changed != nil {
		before = h.Snapshot()
	}
	var n network
	var b bluetooth
	var usb []item
	var nerr, berr, uerr error
	if parts&readNM != 0 {
		n, nerr = readNetwork(conn)
	}
	if parts&readBlueZ != 0 {
		b, berr = readBluetooth(conn)
	}
	if parts&readUSB != 0 {
		usb, uerr = h.scanUSB()
	}
	h.mu.Lock()
	if parts&readNM != 0 {
		h.net, h.netErr = n, ""
		if nerr != nil {
			h.net, h.netErr = network{}, nmUnavailable
		}
		h.checkPortal(conn)
		h.net.WiFiRadio.Scanning = h.net.wifiDevice != "" && time.Now().Before(h.scan.until) && h.net.lastScan == h.scan.since
		h.steady()
		for _, w := range h.net.Networks {
			if w.Active {
				delete(h.refused, w.ID)
			}
		}
	}
	if parts&readBlueZ != 0 {
		if h.bt.adapter != b.adapter {
			h.btBars = nil
		}
		h.bt, h.btErr = b, ""
		if berr != nil {
			h.bt, h.btErr = bluetooth{}, "Bluetooth du poste indisponible. Vérifiez BlueZ."
		}
		h.steadyBluetooth(&h.bt)
	}
	if parts&readUSB != 0 {
		h.setUSB(usb, uerr)
	}
	var actions []func()
	if parts&(readUSB|readBlueZ) != 0 {
		actions = h.track()
	}
	h.mu.Unlock()
	if parts&(readUSB|readBlueZ) != 0 {
		h.apply(actions)
	}
	if changed != nil && !reflect.DeepEqual(before, h.Snapshot()) {
		changed()
	}
}

func (h *Host) refreshUSB(changed func()) {
	usb, err := h.scanUSB()
	h.mu.Lock()
	same := err == nil && reflect.DeepEqual(usb, h.usb)
	// The devices of the Bluetooth VM, which no signal of BlueZ of the host
	// tells: one that connects is placed as a device plugged in (track).
	radio := h.radioConnected()
	if radio != h.radioSeen {
		h.radioSeen, same = radio, false
	}
	var actions []func()
	if !same {
		h.setUSB(usb, err)
		actions = h.track()
	}
	h.mu.Unlock()
	h.apply(actions)
	if !same && changed != nil {
		changed()
	}
}

// apply runs the passthrough actions of track, outside h.mu, and reads the
// attribution from the VMs after the first scan.
func (h *Host) apply(actions []func()) {
	for _, action := range actions {
		action()
	}
	h.mu.Lock()
	first := h.Passthrough != nil && !h.reconciled
	h.mu.Unlock()
	if first {
		h.Reconcile()
	}
}

// Reconcile reads which VM holds each USB device, for example after a VM
// stopped, which gives its devices back to the host, or at the start, when
// devices may still be in a VM of an earlier session.
func (h *Host) Reconcile() {
	if h.Passthrough == nil {
		return
	}
	h.attribution.Lock()
	defer h.attribution.Unlock()
	holders := h.Passthrough.Holders()
	h.mu.Lock()
	h.reconciled = true
	changed := false
	var revokedCameras []string
	for _, it := range h.usb {
		env, held := holders[it.Address.Place()]
		if h.attached[it.ID] != env {
			changed = true
			if held {
				h.attached[it.ID] = env
			} else {
				delete(h.attached, it.ID)
			}
		}
		if it.Kind == settings.KindCamera && held {
			if allowed, _ := h.allowedFor(it); !slices.Contains(allowed, env) {
				revokedCameras = append(revokedCameras, it.ID)
			}
		}
	}
	back := h.giveBack()
	notify := h.changed
	h.mu.Unlock()
	for _, id := range revokedCameras {
		if err := h.detach(id, false); err != nil {
			log.Printf("camera: revoke %s: %v", id, err)
		} else {
			changed = true
		}
	}
	for _, it := range back {
		if h.attachBack(it) {
			changed = true
		}
	}
	if changed && notify != nil {
		notify()
	}
}

// giveBack lists the USB devices to give back to the environments that just
// started (ARCHITECTURE.md 10.4): plugged in, in no VM, last used in that one,
// neither taken from it nor left on the computer by the person (detach,
// IgnoreDevice), still allowed there, and not a key or a disk, which may
// wait to give a file to the computer. Only to the environment they last
// served: none is chosen for them. The first reading of the VMs gives back
// nothing, the devices present at the start staying where they are. The
// caller holds h.mu.
func (h *Host) giveBack() []item {
	running := h.Passthrough.Running()
	previous := h.wasRunning
	h.wasRunning = append([]string{}, running...)
	if previous == nil || h.hard.Asks() {
		return nil
	}
	var back []item
	for _, it := range h.usb {
		env := h.last[it.Identity]
		if env == "" || slices.Contains(previous, env) || !slices.Contains(running, env) ||
			!h.present[it.ID] || h.attached[it.ID] != "" || h.ignored[it.ID] || it.Kind == settings.KindStorage {
			continue
		}
		if allowed, refusal := h.allowedFor(it); refusal == "" && slices.Contains(allowed, env) {
			back = append(back, it)
		}
	}
	return back
}

// attachBack gives a device back to the environment it last served, if
// nothing changed since giveBack: still there at the same address, in no VM,
// allowed, its environment running. A failure leaves it on the computer,
// waiting for the person's choice, without trying again. The caller holds
// h.attribution, not h.mu.
func (h *Host) attachBack(it item) bool {
	h.mu.Lock()
	env := h.last[it.Identity]
	allowed, refusal := h.allowedFor(it)
	valid := env != "" && !h.hard.Asks() && h.present[it.ID] && h.addresses[it.ID] == it.Address && h.attached[it.ID] == "" && !h.ignored[it.ID] &&
		refusal == "" && slices.Contains(allowed, env) && slices.Contains(h.Passthrough.Running(), env)
	h.mu.Unlock()
	if !valid {
		return false
	}
	if err := h.Passthrough.AttachUSB(env, it.Address); err != nil {
		log.Printf("usb: %s back to %s: %v", it.ID, env, err)
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.present[it.ID] {
		return false
	}
	h.attached[it.ID] = env
	return true
}

// running lists the environments that can receive a device. The caller
// holds h.mu.
// HoldStorage keeps the keys plugged in during d on the computer, waiting
// for the person's choice, rather than sending them to the islet: a chooser
// of files on the keys is open, and renews it as long as it is.
func (h *Host) HoldStorage(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.holdStorage = time.Now().Add(d)
}

func (h *Host) running() []string {
	if h.Passthrough == nil {
		return environments()
	}
	return h.Passthrough.Running()
}

// steady gives each Wi-Fi network its signal group, keeping the previous one
// while the signal stays near it, and sorts the list. The caller holds h.mu.
func (h *Host) steady() {
	bars := map[string]int{}
	for i := range h.net.Networks {
		n := &h.net.Networks[i]
		previous, ok := h.bars[n.ID]
		if !ok {
			previous = -1
		}
		n.Bars = settings.SteadyBars(n.Signal, previous)
		bars[n.ID] = n.Bars
	}
	h.bars = bars
	settings.SortNetworks(h.net.Networks)
}

// setUSB records a USB scan. The caller holds h.mu.
func (h *Host) setUSB(usb []item, err error) {
	h.usb, h.usbErr = usb, ""
	if err != nil {
		h.usb, h.usbErr = nil, "Périphériques USB du poste illisibles."
	}
}

// track places the devices that just appeared and forgets the attribution
// of those that left. With passthrough, it returns the actions on the VMs,
// which the caller runs outside h.mu: the devices present at the start are
// read from the VMs instead (Reconcile). The caller holds h.mu.
func (h *Host) track() []func() {
	var actions []func()
	present := map[string]bool{}
	addresses := map[string]settings.USBAddress{}
	for _, it := range h.items() {
		if !it.Connected {
			continue
		}
		present[it.ID] = true
		if it.Bus == settings.BusUSB {
			addresses[it.ID] = it.Address
		}
		if !h.present[it.ID] && (h.Passthrough == nil || h.reconciled) {
			if action := h.route(it); action != nil {
				actions = append(actions, action)
			}
		}
	}
	// A device that left is asked about again when it comes back.
	for id := range h.ignored {
		if !present[id] {
			delete(h.ignored, id)
		}
	}
	for id, env := range h.attached {
		if present[id] {
			continue
		}
		delete(h.attached, id)
		// QEMU keeps an unplugged device; its address will serve another.
		if a, ok := h.addresses[id]; ok && h.Passthrough != nil {
			p := h.Passthrough
			actions = append(actions, func() {
				if err := p.DetachUSB(env, a); err != nil {
					log.Printf("usb: unplugged %s: %v", id, err)
				}
			})
		}
	}
	h.present, h.addresses = present, addresses
	return actions
}

func (h *Host) items() []item {
	b, _ := h.btNow()
	return append(slices.Clone(h.usb), b.items...)
}

// route places a device that just appeared (settings.Destination). A USB
// device goes to its VM through the returned action. The caller holds h.mu.
func (h *Host) route(it item) func() {
	allowed, refusal := h.allowedFor(it)
	delete(h.attached, it.ID)
	if refusal != "" {
		return nil
	}
	env := settings.Destination(allowed, h.running(), h.last[it.Identity])
	// Plugged in to give a file to the computer, a key waits for the
	// person's choice instead of going to the islet; all do when she asked
	// so.
	if env == "" || h.hard.Asks() || it.Kind == settings.KindStorage && time.Now().Before(h.holdStorage) {
		return nil
	}
	if it.Bus != settings.BusUSB || h.Passthrough == nil {
		h.attached[it.ID] = env
		return nil
	}
	p := h.Passthrough
	return func() {
		if it.Kind == settings.KindCamera {
			h.attribution.Lock()
			defer h.attribution.Unlock()
			h.mu.Lock()
			current, _ := h.allowedFor(it)
			valid := h.present[it.ID] && h.addresses[it.ID] == it.Address && slices.Contains(current, env) && h.attached[it.ID] == ""
			h.mu.Unlock()
			if !valid {
				return
			}
		}
		if err := p.AttachUSB(env, it.Address); err != nil {
			log.Printf("usb: %s to %s: %v", it.ID, env, err)
			return
		}
		h.mu.Lock()
		if h.present[it.ID] {
			h.attached[it.ID] = env
		}
		h.mu.Unlock()
	}
}

// deviceSupport is what Osixia Atoll admits of a device, whatever the rules,
// as osixia-atoll-agent does (devices.Admitted): to the islets, kept by the
// computer, or refused.
func deviceSupport(it item) (allowed []string, refusal string) {
	toIslets, refusal := devices.Admitted(it.Kind, it.WiFi)
	if toIslets {
		return environments(), ""
	}
	return nil, refusal
}

// allowedFor is the environments that may receive a device, by the rules, and
// why none may. The rules of an islet come before those of every islet: a
// device these refuse may still go there. The caller holds h.mu.
func (h *Host) allowedFor(it item) (allowed []string, refusal string) {
	support, base := deviceSupport(it)
	d := settings.Device{Name: it.Name, Kind: it.Kind, Bus: it.Bus, Identity: it.Identity}
	// The policy alone lets in a device of an unknown kind.
	if it.Kind == settings.KindUnknown && it.Bus == settings.BusUSB && h.hard.Environment != nil {
		support = environments()
	}
	if len(support) == 0 {
		// A kind the computer keeps that a rule may name, such as phones in
		// Bluetooth, follows them too.
		if base == "" && slices.Contains(settings.HardenedKinds, settings.KindKey(it.Bus, it.Kind)) {
			return nil, h.hard.Refusal(d)
		}
		return nil, base
	}
	if h.hard.Disabled != nil {
		if r := h.hard.Disabled(d); r != "" {
			return nil, cmp.Or(base, r)
		}
	}
	if allowed = h.hard.Keep(support, d); len(allowed) > 0 {
		return allowed, ""
	}
	return allowed, cmp.Or(base, h.hard.Refusal(d))
}

// Harden sets what the user hardens of the device policy; the devices given
// to an environment that no longer lets them in come back to the host, where
// they wait.
func (h *Host) Harden(hard settings.Hardening) error {
	h.attribution.Lock()
	defer h.attribution.Unlock()
	h.mu.Lock()
	h.hard = hard
	var back []string
	for _, it := range h.items() {
		if env := h.attached[it.ID]; env != "" {
			if allowed, _ := h.allowedFor(it); !slices.Contains(allowed, env) {
				back = append(back, it.ID)
			}
		}
	}
	h.mu.Unlock()
	var errs []error
	for _, id := range back {
		errs = append(errs, h.detach(id, false))
	}
	return errors.Join(errs...)
}

func (h *Host) Snapshot() settings.Snapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	cards := h.cards()
	onCards := cards != nil
	n := h.current(cards)
	s := n.Snapshot
	s.LinkLevel = networkLevel(n, !onCards && h.netErr != "")
	s.Networks = append([]settings.Network{}, s.Networks...)
	if !onCards {
		refusals := h.hostRefusals()
		for i := range s.Networks {
			s.Networks[i].Refused = h.refused[s.Networks[i].ID]
			if _, ok := refusals[s.Networks[i].ID]; ok {
				s.Networks[i].Forbidden = true
			}
		}
	}
	s.Ethernet = append([]settings.EthernetInterface{}, s.Ethernet...)
	s.SavedNetworks = append([]settings.SavedNetwork{}, s.SavedNetworks...)
	s.Tunnels = []settings.Tunnel{}
	if h.netErr != "" && !onCards {
		s.NetworkError, s.EthernetError = h.netErr, h.netErr
	}
	bt, btErr := h.btNow()
	s.Bluetooth = bt.Bluetooth
	s.Devices = make([]settings.Device, 0, len(h.usb)+len(bt.items))
	for _, it := range append(slices.Clone(h.usb), bt.items...) {
		allowed, refusal := h.allowedFor(it)
		support, base := deviceSupport(it)
		// Only a device that serves this computer, a keyboard, a mouse or a
		// USB headset with its keys, is asked about as a keyboard. The
		// keyboard of a device an islet may receive, a security key or a
		// stick, stays blocked on this computer without question (osixia-atoll-agent
		// keeps it waiting): the device goes whole to the islet that wants it.
		input, code, typed, failures := "", "", "", 0
		if len(support) == 0 {
			input, code, typed, failures = it.Input, it.Code, it.Typed, it.Failures
		}
		if input == "refused" {
			refusal, base = "vous l’avez refusé", "refused"
		}
		s.Devices = append(s.Devices, settings.Device{ID: it.ID, Name: it.Name, Announced: it.Announced, Kind: it.Kind, SecurityKey: it.SecurityKey, Bus: it.Bus, Identity: it.Identity,
			Allowed: append([]string{}, allowed...), Refusal: refusal, Hardened: refusal != "" && base == "", NotOffered: refusal == settings.NotOffered, Attached: h.attached[it.ID], Last: h.last[it.Identity], USBVM: it.Address.VM != "",
			Paired: it.Paired, Connected: it.Connected, Heard: it.Bus == settings.BusBluetooth && it.RSSI != nil, Bars: max(it.Bars, 0), Ignored: h.ignored[it.ID], Waiting: input == "waiting", Declined: input == "refused", Code: code, Typed: typed, Failures: failures,
			PairingCode: it.PairingCode, PairingEntered: it.PairingEntered, PairingConfirm: it.PairingConfirm, Lend: it.Lend, LendReason: it.LendReason,
			LendRemembered: it.LendRemembered, LendIdentity: it.LendIdentity, Streaming: it.Streaming})
	}
	settings.LabelDevices(s.Devices)
	s.DevicesError = h.usbErr
	if btErr != "" {
		s.DevicesError = btErr
	}
	return s
}

func networkLevel(n network, unavailable bool) settings.NetworkLevel {
	switch {
	case unavailable:
		return settings.NetworkUnknown
	case n.Portal.Detected:
		return settings.NetworkActionRequired
	case n.online:
		return settings.NetworkConnected
	case n.connecting:
		return settings.NetworkConnecting
	}
	return settings.NetworkError
}

func (h *Host) PeripheralLevel(s settings.Snapshot, environment, bus string) settings.PeripheralLevel {
	h.mu.Lock()
	hard := h.hard
	h.mu.Unlock()
	// A keyboard to accept, or a dock to lend, concerns the computer: every
	// bar marks it.
	if slices.ContainsFunc(s.Devices, func(d settings.Device) bool {
		return d.Bus == bus && (d.AsksKeyboard() || d.Lend == "waiting") && d.Pending()
	}) {
		return settings.PeripheralPending
	}
	if environment == "" || !hard.BusAllows(environment, bus) {
		return settings.PeripheralNone
	}
	if bus == settings.BusBluetooth {
		if !s.Bluetooth.Present {
			return settings.PeripheralNone
		}
		if !s.Bluetooth.Enabled {
			return settings.PeripheralOff
		}
	}
	if slices.ContainsFunc(s.Devices, func(d settings.Device) bool {
		return d.Kind != settings.KindCamera && d.Bus == bus && d.Pending() && slices.Contains(d.Allowed, environment)
	}) {
		return settings.PeripheralPending
	}
	return settings.PeripheralReady
}

// connection returns the system bus and the last network and Bluetooth
// states, or an error while the bus is unavailable.
func (h *Host) connection() (*dbus.Conn, network, bluetooth, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conn == nil {
		return nil, network{}, bluetooth{}, errors.New(busUnavailable)
	}
	return h.conn, h.net, h.bt, nil
}

// after reads the state again once an action is done, so that the next
// snapshot shows its effect.
func (h *Host) after(parts refreshParts, err error) error {
	h.mu.Lock()
	conn := h.conn
	h.mu.Unlock()
	if conn != nil {
		h.refresh(conn, nil, parts)
	}
	return err
}

func (h *Host) SetWiFiEnabled(enabled bool) error {
	if ok, err := h.onCards(func(ctx context.Context, c Cards) error { return c.SetWiFiEnabled(ctx, enabled) }); ok {
		return err
	}
	conn, _, _, err := h.connection()
	if err != nil {
		return err
	}
	if err := setProp(conn, nmName, nmPath, nmName, "WirelessEnabled", enabled); err != nil || !enabled {
		if err == nil {
			h.keepOnAgent(func(ctx context.Context, c Cards) error { return c.SetWiFiEnabled(ctx, enabled) })
		}
		return h.after(readNM, nmError(err))
	}
	h.keepOnAgent(func(ctx context.Context, c Cards) error { return c.SetWiFiEnabled(ctx, enabled) })
	// Turned on, the device searches by itself once ready, too early for a
	// search asked meanwhile: that one shows as in progress.
	h.mu.Lock()
	h.scan.since, h.scan.until = h.net.lastScan, time.Now().Add(scanFor)
	h.mu.Unlock()
	time.AfterFunc(scanFor, func() { _ = h.after(readNM, nil) })
	return h.after(readNM, nil)
}

func (h *Host) RefreshWiFi() error {
	if ok, err := h.onCards(func(ctx context.Context, c Cards) error { return c.ScanWiFi(ctx) }); ok {
		return err
	}
	conn, n, _, err := h.connection()
	if err != nil {
		return err
	}
	if n.wifiDevice == "" {
		return errors.New(noWiFiAdapter)
	}
	// A scan refused leaves the list as it is: NetworkManager (1.28 and
	// later) takes one asked while the device already scans, and refuses
	// one only when the device cannot scan, with the same error name
	// (NotAllowed) for every reason. A scan shows as in progress until the
	// device finds the networks again.
	if err := conn.Object(nmName, n.wifiDevice).Call(nmWireless+".RequestScan", 0, map[string]dbus.Variant{}).Err; err == nil {
		h.mu.Lock()
		h.scan.since, h.scan.until = n.lastScan, time.Now().Add(scanFor)
		h.mu.Unlock()
		time.AfterFunc(scanFor, func() { _ = h.after(readNM, nil) })
	}
	return h.after(readNM, nil)
}

func (h *Host) ConnectWiFi(id, password string) error {
	if ok, err := h.onCards(func(ctx context.Context, c Cards) error {
		ssid, err := ssidOf(id)
		if err != nil {
			return err
		}
		return c.ConnectWiFi(ctx, &agentv1.WifiLogin{Ssid: ssid, Password: password})
	}); ok {
		return err
	}
	if err := h.hostRefusals()[id]; err != nil {
		return err
	}
	conn, n, _, err := h.connection()
	if err != nil {
		return err
	}
	h.retry(id)
	return h.after(readNM, connectWiFi(conn, n, id, password))
}

func (h *Host) ConnectEnterpriseWiFi(id string, login settings.EnterpriseLogin) error {
	if ok, err := h.onCards(func(ctx context.Context, c Cards) error {
		if err := login.Check(); err != nil {
			return err
		}
		ssid, err := ssidOf(id)
		if err != nil {
			return err
		}
		return c.ConnectWiFi(ctx, &agentv1.WifiLogin{Ssid: ssid, Enterprise: &agentv1.EnterpriseLogin{Method: cardsMethods[login.Method],
			Identity: strings.TrimSpace(login.Identity), Password: login.Password, Domain: login.Domain}})
	}); ok {
		return err
	}
	if err := h.hostRefusals()[id]; err != nil {
		return err
	}
	conn, n, _, err := h.connection()
	if err != nil {
		return err
	}
	h.retry(id)
	return h.after(readNM, connectEnterprise(conn, n, id, login))
}

// JoinOtherWiFi joins a network typed by its name, through the network VM
// only: osixia-atoll-agent saves it even out of range.
func (h *Host) JoinOtherWiFi(other settings.OtherWiFi) error {
	if ok, err := h.onCards(func(ctx context.Context, c Cards) error {
		ssid := []byte(other.Name)
		if strings.TrimSpace(other.Name) == "" || len(ssid) > 32 {
			return errors.New("Indiquez le nom du réseau, de 32 caractères au plus.")
		}
		login := &agentv1.WifiLogin{Ssid: ssid, Password: other.Password, Hidden: other.Hidden, Keep: true}
		if e := other.Enterprise; e != nil {
			if err := e.Check(); err != nil {
				return err
			}
			login.Password = ""
			login.Enterprise = &agentv1.EnterpriseLogin{Method: cardsMethods[e.Method], Identity: strings.TrimSpace(e.Identity), Password: e.Password, Domain: e.Domain}
		}
		return c.ConnectWiFi(ctx, login)
	}); ok {
		return err
	}
	return errors.New("Un réseau par son nom ne s’ajoute que lorsque les cartes réseau sont isolées.")
}

// retry forgets a refusal before a new attempt.
func (h *Host) retry(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.refused, id)
}

// DisconnectWiFi leaves the current network; NetworkManager does not join it
// again by itself until the user connects.
func (h *Host) DisconnectWiFi() error {
	if ok, err := h.onCards(func(ctx context.Context, c Cards) error { return c.DisconnectWiFi(ctx) }); ok {
		return err
	}
	conn, n, _, err := h.connection()
	if err != nil {
		return err
	}
	if n.wifiActive == "" {
		return nil
	}
	return h.after(readNM, nmError(conn.Object(nmName, nmPath).Call(nmName+".DeactivateConnection", 0, n.wifiActive).Err))
}

// ForgetWiFi forgets a saved network: NetworkManager deletes its
// connections, and leaves it if it is joined.
func (h *Host) ForgetWiFi(id string) error {
	if vm := h.cards(); vm != nil {
		_, err := h.onCards(func(ctx context.Context, c Cards) error {
			saved, err := savedID(vm, id)
			if err != nil {
				return err
			}
			return c.ForgetWiFi(ctx, saved)
		})
		return err
	}
	conn, _, _, err := h.connection()
	if err != nil {
		return err
	}
	h.retry(id)
	return h.after(readNM, forgetWiFi(conn, id))
}

func (h *Host) SetEthernetEnabled(name string, enabled bool) error {
	// The cards of the network VM are named by their MAC address.
	if ok, err := h.onCards(func(ctx context.Context, c Cards) error { return c.SetEthernetEnabled(ctx, name, enabled) }); ok {
		return err
	}
	conn, n, _, err := h.connection()
	if err != nil {
		return err
	}
	path, ok := n.ethernetPaths[name]
	if !ok {
		return errors.New("Prise réseau inconnue.")
	}
	err = setEthernet(conn, path, enabled)
	if mac := cardAddress(name); err == nil && mac != "" {
		h.keepOnAgent(func(ctx context.Context, c Cards) error { return c.SetEthernetEnabled(ctx, mac, enabled) })
	}
	return h.after(readNM, err)
}

// keepOnAgent gives osixia-atoll-agent a change the person made to the Wi-Fi or a
// cable while the computer holds the cards: it keeps it, to find it again
// in the network VM and when the cards come back (ARCHITECTURE.md 11.6.4).
// Without the agent, nothing to keep; a failure is noted only, the change
// being made.
func (h *Host) keepOnAgent(keep func(ctx context.Context, c Cards) error) {
	if h.Cards == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cardsTime)
	defer cancel()
	if err := keep(ctx, h.Cards); err != nil {
		log.Printf("network: kept by the agent: %v", err)
	}
}

// cardAddress reads the MAC address of the card name of the computer, in
// lower case, empty when unknown.
func cardAddress(name string) string {
	if name == "" || strings.ContainsAny(name, "/.") {
		return ""
	}
	data, err := os.ReadFile(filepath.Join("/sys/class/net", name, "address"))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(data)))
}

func (h *Host) SetAllEthernetEnabled(enabled bool) error {
	if vm := h.cards(); vm != nil {
		_, err := h.onCards(func(ctx context.Context, c Cards) error {
			var errs []error
			for _, e := range vm.Ethernet {
				// A card forbidden on this computer stays off.
				if e.Forbidden && enabled {
					continue
				}
				errs = append(errs, c.SetEthernetEnabled(ctx, e.Mac, enabled))
			}
			return errors.Join(errs...)
		})
		return err
	}
	conn, n, _, err := h.connection()
	if err != nil {
		return err
	}
	var first error
	for _, path := range n.ethernetPaths {
		if err := setEthernet(conn, path, enabled); err != nil && first == nil {
			first = err
		}
	}
	return h.after(readNM, first)
}

var errNoTunnels = errors.New("Aucun réseau privé n’est défini sur cet ordinateur.")

func (h *Host) SetTunnelEnabled(string, string, bool) error { return errNoTunnels }
func (h *Host) RetryTunnels() error                         { return nil }

// SetPortalOpen cannot open the page yet: it must open in a disposable system
// VM, never in the host interface (ARCHITECTURE.md 9.4).
func (h *Host) SetPortalOpen(open bool) error {
	if open {
		return errors.New("La page de connexion ne peut pas s’ouvrir sur cet ordinateur.")
	}
	return nil
}

// CheckPortal asks NetworkManager to test the connectivity again, and the
// host its own captive portal test, for example after a sign-in.
func (h *Host) CheckPortal() error {
	h.retestPortal()
	conn, _, _, err := h.connection()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return h.after(readNM, nmError(conn.Object(nmName, nmPath).CallWithContext(ctx, nmName+".CheckConnectivity", 0).Err))
}

// device finds a present device and its policy: the one shown under id, never
// another plugged in on its socket since, which it names. The caller holds
// h.mu.
func (h *Host) device(id string) (item, []string, string, error) {
	for _, it := range h.items() {
		if it.ID == id {
			allowed, refusal := h.allowedFor(it)
			return it, allowed, refusal, nil
		}
	}
	if at, mark := agentipc.CutUSBRef(id); mark != "" {
		for _, it := range h.items() {
			if other, _ := agentipc.CutUSBRef(it.ID); other == at {
				return item{}, nil, "", errors.New("Ce périphérique a été débranché. Branché ici maintenant : " + it.Name + ".")
			}
		}
		return item{}, nil, "", errors.New("Ce périphérique n’est plus branché.")
	}
	return item{}, nil, "", errors.New("Périphérique introuvable.")
}

// AttachDevice gives a device to an environment, by its identifier. With
// passthrough, a USB device leaves the VM that held it, then goes to the VM
// of the environment, which must run; otherwise the attribution is
// simulated. An unknown islet is refused.
func (h *Host) AttachDevice(id, environment string) error {
	islet, known := catalog.Find(environment)
	if !known {
		return errors.New("Îlot inconnu.")
	}
	// A paired device of the Bluetooth VM is used in one gesture: connected
	// first if it is not (radio.go).
	if err := h.connectForUse(id, environment); err != nil {
		return err
	}
	h.attribution.Lock()
	defer h.attribution.Unlock()
	h.mu.Lock()
	it, allowed, refusal, err := h.device(id)
	previous, p := h.attached[id], h.Passthrough
	h.mu.Unlock()
	switch {
	case err != nil:
		return err
	case refusal != "":
		return errors.New("Ce périphérique n’est pas disponible : " + refusal + ".")
	case len(allowed) == 0:
		return errors.New("Ce périphérique marche déjà partout.")
	case !slices.Contains(allowed, environment):
		return errors.New("Les réglages de " + islet.Name + " n’autorisent pas ce périphérique.")
	case !it.Connected:
		return errors.New("Connectez d’abord ce périphérique.")
	}
	if it.Bus == settings.BusUSB && p != nil && previous != environment {
		if !slices.Contains(p.Running(), environment) {
			return errors.New("Démarrez d’abord " + islet.Name + ".")
		}
		if previous != "" {
			if err := p.DetachUSB(previous, it.Address); err != nil {
				return err
			}
			h.mu.Lock()
			delete(h.attached, id)
			h.mu.Unlock()
		}
		if err := p.AttachUSB(environment, it.Address); err != nil {
			// It may have changed since the list was read.
			h.WakeUSB()
			return err
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attached[id] = environment
	h.setLast(it.Identity, environment)
	return nil
}

// BorrowDevice takes a device from its environment for an operation of the
// computer, a file to read on a key or the code of a security key
// (ARCHITECTURE.md 11.6.1, « Une clé qu’un îlot tient »): its environment
// of last use kept, GiveDeviceBack gives it back.
func (h *Host) BorrowDevice(id string) error {
	h.attribution.Lock()
	defer h.attribution.Unlock()
	h.mu.Lock()
	env := h.attached[id]
	h.mu.Unlock()
	if env == "" {
		return nil
	}
	if err := h.detach(id, false); err != nil {
		return err
	}
	h.mu.Lock()
	h.borrowed[id] = env
	h.mu.Unlock()
	return nil
}

// GiveDeviceBack gives a device BorrowDevice took back to its environment,
// if still there, in no other one, still allowed there and running; else it
// stays on the computer, its environment of last use kept, as at a plug.
func (h *Host) GiveDeviceBack(id string) {
	h.attribution.Lock()
	defer h.attribution.Unlock()
	h.mu.Lock()
	env, ok := h.borrowed[id]
	delete(h.borrowed, id)
	if !ok {
		h.mu.Unlock()
		return
	}
	it, allowed, refusal, err := h.device(id)
	p := h.Passthrough
	valid := err == nil && refusal == "" && slices.Contains(allowed, env) && it.Connected && h.attached[id] == "" &&
		(it.Bus != settings.BusUSB || p == nil || slices.Contains(p.Running(), env))
	h.mu.Unlock()
	if !valid {
		return
	}
	if it.Bus == settings.BusUSB && p != nil {
		if err := p.AttachUSB(env, it.Address); err != nil {
			log.Printf("usb: %s back to %s: %v", id, env, err)
			return
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.present[id] {
		h.attached[id] = env
	}
}

// DetachDevice puts a device back on the host and forgets its environment.
func (h *Host) DetachDevice(id string) error {
	h.attribution.Lock()
	defer h.attribution.Unlock()
	return h.detach(id, true)
}

// detach puts a device back on the host; forget drops its environment of
// last use, so that it does not go back there.
func (h *Host) detach(id string, forget bool) error {
	h.mu.Lock()
	it, _, _, err := h.device(id)
	previous, p := h.attached[id], h.Passthrough
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if it.Bus == settings.BusUSB && p != nil && previous != "" {
		if err := p.DetachUSB(previous, it.Address); err != nil {
			return err
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.attached, id)
	if forget {
		// Taken from its environment by the person, it stays on the
		// computer without question.
		h.setLast(it.Identity, "")
		h.ignored[id] = true
	}
	return nil
}

// IgnoreDevice leaves a waiting device on the computer, without question,
// until it is plugged in or connected again.
func (h *Host) IgnoreDevice(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, _, err := h.device(id); err != nil {
		return err
	}
	h.ignored[id] = true
	return nil
}

func (h *Host) SetBluetoothEnabled(enabled bool) error {
	if ok, err := h.onRadio(func(ctx context.Context, r Radio) error { return r.SetBluetoothEnabled(ctx, enabled) }); ok {
		return err
	}
	conn, _, b, err := h.connection()
	if err != nil {
		return err
	}
	if !b.Present {
		return errors.New("Pas de Bluetooth sur cet ordinateur.")
	}
	if enabled {
		return h.after(readBlueZ, powerBluetooth(conn, b.adapter))
	}
	return h.after(readBlueZ, bluezError(setProp(conn, bluezName, b.adapter, bluezAdapter, "Powered", false)))
}

// ScanBluetooth searches for nearby devices for a bounded time.
func (h *Host) ScanBluetooth() error {
	if ok, err := h.onRadio(func(ctx context.Context, r Radio) error { return r.ScanBluetooth(ctx) }); ok {
		return err
	}
	conn, _, b, err := h.connection()
	if err != nil {
		return err
	}
	if !b.Present || !b.Enabled {
		return errors.New("Activez d’abord le Bluetooth.")
	}
	if err := conn.Object(bluezName, b.adapter).Call(bluezAdapter+".StartDiscovery", 0).Err; err != nil && !b.Discovering {
		return bluezError(err)
	}
	h.mu.Lock()
	if h.stopScan != nil {
		h.stopScan.Stop()
	}
	h.stopScan = time.AfterFunc(discoveryTime, func() {
		_ = conn.Object(bluezName, b.adapter).Call(bluezAdapter+".StopDiscovery", 0).Err
	})
	h.mu.Unlock()
	return h.after(readBlueZ, nil)
}

// PairBluetooth pairs a device the policy does not refuse, trusts it so that
// it reconnects, and connects it. The agent accepts the pairing of this
// device only meanwhile (bluetooth_agent.go). A device that fails the
// pairing alone may pair on connecting, as a speaker tried did: the
// connection is tried then, and counts once the device is paired.
func (h *Host) PairBluetooth(id string) error {
	// With the Bluetooth VM, the policy here, the pairing in the VM, which
	// accepts only the pairing osixia-atoll-agent asks for.
	if h.radio() != nil {
		h.mu.Lock()
		_, _, refusal, err := h.device(id)
		h.mu.Unlock()
		if err != nil {
			return err
		}
		if refusal != "" {
			return errors.New("Ce périphérique n’est pas disponible : " + refusal + ".")
		}
		_, err = h.onRadio(func(ctx context.Context, r Radio) error {
			address, err := addressOf(id)
			if err != nil {
				return err
			}
			return r.PairBluetooth(ctx, address)
		})
		return err
	}
	conn, _, b, err := h.connection()
	if err != nil {
		return err
	}
	path, err := b.device(id)
	if err != nil {
		return err
	}
	h.mu.Lock()
	_, _, refusal, err := h.device(id)
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if refusal != "" {
		return errors.New("Ce périphérique n’est pas disponible : " + refusal + ".")
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	device := conn.Object(bluezName, path)
	// osixia-atoll-agent, pairing agent of BlueZ, accepts this pairing alone
	// (ARCHITECTURE.md 10.4): without it, nothing pairs.
	address, err := addressOf(id)
	if err != nil {
		return err
	}
	if h.Pairing == nil {
		return errPairingUnavailable
	}
	if err := h.Pairing.StartHostPairing(ctx, address); err != nil {
		return err
	}
	pairErr := device.CallWithContext(ctx, bluezDevice+".Pair", 0).Err
	reason, endErr := h.Pairing.EndHostPairing(ctx, address)
	if pairErr != nil && authFailed(pairErr) && reason == "" && endErr == nil {
		// A device that fails to pair alone may pair by connecting.
		if h.Pairing.StartHostPairing(ctx, address) == nil {
			if device.CallWithContext(ctx, bluezDevice+".Connect", 0).Err == nil && devicePaired(device) {
				pairErr = nil
			}
			reason, endErr = h.Pairing.EndHostPairing(ctx, address)
		}
	}
	// A lock can revoke the pairing even if BlueZ returned success.
	// Without the agent's final approval never trust or connect it.
	if endErr != nil {
		return h.after(readBlueZ, endErr)
	}
	if reason != "" {
		return h.after(readBlueZ, errors.New(reason))
	}
	if err := bluezError(pairErr); err != nil {
		return h.after(readBlueZ, err)
	}
	_ = setProp(conn, bluezName, path, bluezDevice, "Trusted", true)
	return h.after(readBlueZ, bluezError(device.CallWithContext(ctx, bluezDevice+".Connect", 0).Err))
}

func (h *Host) SetBluetoothConnected(id string, connected bool) error {
	if ok, err := h.onRadio(func(ctx context.Context, r Radio) error {
		address, err := addressOf(id)
		if err != nil {
			return err
		}
		return r.SetBluetoothConnected(ctx, address, connected)
	}); ok {
		return err
	}
	conn, _, b, err := h.connection()
	if err != nil {
		return err
	}
	path, err := b.device(id)
	if err != nil {
		return err
	}
	method := bluezDevice + ".Disconnect"
	if connected {
		method = bluezDevice + ".Connect"
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return h.after(readBlueZ, bluezError(conn.Object(bluezName, path).CallWithContext(ctx, method, 0).Err))
}

// ConfirmBluetooth answers the comparison of the code a device shows while
// it pairs, by the VM of the Bluetooth only: BlueZ on the host asks none.
func (h *Host) ConfirmBluetooth(id string, same bool) error {
	done, err := h.onRadio(func(ctx context.Context, r Radio) error {
		address, err := addressOf(id)
		if err != nil {
			return err
		}
		return r.ConfirmBluetooth(ctx, address, same)
	})
	if !done {
		return errors.New("Ce code n’est plus demandé.")
	}
	return err
}

// ForgetBluetooth removes the pairing and the remembered environment.
func (h *Host) ForgetBluetooth(id string) error {
	if h.radio() != nil {
		h.mu.Lock()
		if it, _, _, err := h.device(id); err == nil {
			h.setLast(it.Identity, "")
		}
		h.mu.Unlock()
		_, err := h.onRadio(func(ctx context.Context, r Radio) error {
			address, err := addressOf(id)
			if err != nil {
				return err
			}
			return r.ForgetBluetooth(ctx, address)
		})
		return err
	}
	conn, _, b, err := h.connection()
	if err != nil {
		return err
	}
	path, err := b.device(id)
	if err != nil {
		return err
	}
	h.mu.Lock()
	if it, _, _, err := h.device(id); err == nil {
		h.setLast(it.Identity, "")
	}
	h.mu.Unlock()
	return h.after(readBlueZ, bluezError(conn.Object(bluezName, b.adapter).Call(bluezAdapter+".RemoveDevice", 0, path).Err))
}

// setLast remembers the islet a device last served, or forgets it, and
// keeps it (KeepLast). The caller holds h.mu.
func (h *Host) setLast(identity, env string) {
	if env == "" {
		delete(h.last, identity)
	} else {
		h.last[identity] = env
	}
	if h.KeepLast != nil {
		h.KeepLast(identity, env)
	}
}

// ForgetIslet forgets the devices that last served the islet id, which
// leaves: another one taking its identifier later receives none of them.
func (h *Host) ForgetIslet(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for identity, env := range h.last {
		if env == id {
			delete(h.last, identity)
		}
	}
}

// RememberLast gives the islets the devices last served, kept from before
// (KeepLast); before Run.
func (h *Host) RememberLast(last map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	maps.Copy(h.last, last)
}

// Refusals of a Wi-Fi network osixia-atoll-agent keeps the host from joining,
// in the words of the network VM.
var (
	errWiFiForbidden   = errors.New("Ce type de réseau n’est pas autorisé sur cet ordinateur.")
	errWiFiUnsupported = errors.New("Les réseaux WEP ne sont pas sûrs et ne sont pas pris en charge.")
)

// hostRefusals are the networks osixia-atoll-agent keeps the host from
// joining, by identifier, with their refusal; none without the agent.
func (h *Host) hostRefusals() map[string]error {
	refusals := map[string]error{}
	if h.HostWifi == nil {
		return refusals
	}
	for _, w := range h.HostWifi() {
		err := errWiFiForbidden
		if w.Refusal == agentv1.HostWifiRefusal_HOST_WIFI_REFUSAL_UNSUPPORTED {
			err = errWiFiUnsupported
		}
		refusals[networkID(w.Ssid)] = err
	}
	return refusals
}
