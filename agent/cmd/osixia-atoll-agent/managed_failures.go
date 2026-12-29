package main

import (
	"context"
	"errors"
	"log"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// What an open islet could not be given (ARCHITECTURE.md 11.1, « Réseau ou
// périphérique non donné »): its network, told after a few close tries and
// tried again every minute, and the USB devices that waited for it, told
// without another try.

// networkTries are the close tries before a network is told not plugged,
// networkPause the wait after the first, longer each time, networkRetryTime
// the wait before each try that follows. The times are moved by tests.
const networkTries = 3

var (
	networkPause     = time.Second
	networkRetryTime = time.Minute
)

// networkNotPlugged is the failure to plug the network of an islet that may
// have it, its link left down; never that of a cut.
type networkNotPlugged struct{ error }

func (e networkNotPlugged) Unwrap() error { return e.error }

// plugNetwork applies the network of the islet for a request: plugged or
// cut. One that could not be plugged is tried again then told as at its
// answer (giveNetwork), not refused to the interface too. The caller holds
// stationLock.transitions.
func (m *managedIslets) plugNetwork(ctx context.Context, id string, d *managedIslet) error {
	err := m.setNetwork(ctx, id, d)
	var unplugged networkNotPlugged
	if errors.As(err, &unplugged) && m.boots.Load() != nil {
		log.Printf("managed islet %s: network not given: %v", id, err)
		go m.giveNetwork(id, d)
		return nil
	}
	if err == nil {
		m.networkSettled(d)
	}
	return err
}

// networkTry is which try of the network of an islet is made.
type networkTry int

const (
	// closeTry is followed by another; lastTry tells its failure; laterTry,
	// that of each minute, too, only unlocked and while the islet runs.
	closeTry networkTry = iota
	lastTry
	laterTry
)

// tryNetwork plugs the network of the islet if it may have it now, every
// check made again, during the boot run only; false when it could not.
func (m *managedIslets) tryNetwork(id string, d *managedIslet, run uint64, try networkTry) (done bool) {
	boots := m.boots.Load()
	if boots == nil || boots.station == nil {
		return true
	}
	boots.station.transition(func(phase agentv1.StationLock_Phase) {
		if done = d.boot.run.Load() != run; done {
			return
		}
		if try == laterTry && phase != agentv1.StationLock_PHASE_UNSPECIFIED {
			m.armNetwork(id, d)
			return
		}
		state, err := m.networkOnce(id, d, try)
		switch {
		case err != nil:
			log.Printf("managed islet %s: network not given: %v", id, err)
			if try != closeTry {
				m.networkNotGiven(id, d, run)
			}
		case try == laterTry && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED:
			// Its resume arms the next try (followRun).
			done = true
		default:
			done = true
			m.networkSettled(d)
		}
	})
	return done
}

// networkOnce is a try of tryNetwork, under stationLock.transitions: the
// state of the islet, off when it is not to have its network.
func (m *managedIslets) networkOnce(id string, d *managedIslet, try networkTry) (agentv1.PilotIsletState, error) {
	const off = agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF
	if !d.network || d.mac == "" || m.registered(id) != d {
		return off, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	virsh, err := managedDomain(ctx, id, d.uuid)
	if err != nil {
		return off, err
	}
	state, err := readPilotIsletState(ctx, virsh)
	if err != nil || state == off || try == laterTry && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED {
		return state, err
	}
	return state, m.setNetwork(ctx, id, d)
}

// networkNotGiven tells the interface that the network of the islet could
// not be plugged, and tries again later.
func (m *managedIslets) networkNotGiven(id string, d *managedIslet, run uint64) {
	d.boot.mu.Lock()
	if d.boot.run.Load() != run {
		d.boot.mu.Unlock()
		return
	}
	first := !d.boot.networkFailed
	d.boot.networkFailed = true
	d.boot.mu.Unlock()
	m.armNetwork(id, d)
	if first {
		log.Printf("managed islet %s: without network, tried again every %v", id, networkRetryTime)
		m.tellFailures()
	}
}

// networkSettled ends a failure of the network: plugged, cut, or its islet
// off.
func (m *managedIslets) networkSettled(d *managedIslet) {
	d.boot.mu.Lock()
	failed := d.boot.networkFailed
	d.boot.networkFailed = false
	d.boot.disarmNetwork()
	d.boot.mu.Unlock()
	if failed {
		m.tellFailures()
	}
}

// armNetwork tries again later the network of an islet whose network
// failed, by one timer; it does nothing for the others.
func (m *managedIslets) armNetwork(id string, d *managedIslet) {
	d.boot.mu.Lock()
	defer d.boot.mu.Unlock()
	if !d.boot.networkFailed || d.boot.networkRetry != nil {
		return
	}
	run := d.boot.run.Load()
	var timer *time.Timer
	timer = time.AfterFunc(networkRetryTime, func() {
		d.boot.mu.Lock()
		current := d.boot.networkRetry == timer
		if current {
			d.boot.networkRetry = nil
		}
		d.boot.mu.Unlock()
		if current {
			m.tryNetwork(id, d, run, laterTry)
		}
	})
	d.boot.networkRetry = timer
}

// disarmNetwork stops the next try; the caller holds mu.
func (b *isletBoot) disarmNetwork() {
	if b.networkRetry != nil {
		b.networkRetry.Stop()
		b.networkRetry = nil
	}
}

// forgetFailures ends every failure of a boot; the caller holds mu.
func (b *isletBoot) forgetFailures() {
	b.networkFailed = false
	b.disarmNetwork()
	b.giving, b.usbFailed = nil, nil
}

// usbAsk is a request for the device that was plugged in when it was made,
// by the mark of that plugging (agentipc.USBRef): another device on the same
// socket gets nothing from it.
type usbAsk struct {
	request  *agentv1.Request
	identity string
}

// usbAsked is the mark of the device a request is for.
func usbAsked(r *agentv1.Request) string {
	_, mark := agentipc.CutUSBRef(r.Id)
	return mark
}

// usbGone is what the USB VM tells a device unplugged to, hostUSBEvent what
// follows the USB events of the kernel of the computer, usbReturned what
// the USB VM tells its return to, usbListed what judges again the devices
// given when its inventory changed, all set by main.
var (
	usbGone      atomic.Pointer[func(busID, mark string)]
	hostUSBEvent atomic.Pointer[func()]
	usbReturned  atomic.Pointer[func()]
	usbListed    atomic.Pointer[func()]
	// usbUPS is what the USB VM tells its UPS to (batteryGuard.UpdateUPS).
	usbUPS atomic.Pointer[func(*usbvmv1.Ups)]
)

// usbIdentity is the mark of the device key names now, empty without it.
// Moved by tests.
var usbIdentity = func(m *managedIslets, key string) string {
	if bus, ok := strings.CutPrefix(key, "usb:"); ok {
		if boots := m.boots.Load(); boots != nil && boots.usbNow != nil {
			if usb := boots.usbNow(); usb != nil {
				return usb.Mark(bus)
			}
		}
		return ""
	}
	device, err := hostUSBOf(key)
	if err != nil {
		return ""
	}
	return agentipc.HostUSBMark(hostUSBRoot, device.BusId)
}

// usbAway tells whether the device was in the USB VM when it stopped, and
// may come back with the next one: neither plugged nor unplugged. Moved by
// tests.
var usbAway = func(m *managedIslets, key, identity string) bool {
	bus, ok := strings.CutPrefix(key, "usb:")
	boots := m.boots.Load()
	if !ok || boots == nil || boots.usbNow == nil {
		return false
	}
	usb := boots.usbNow()
	return usb != nil && usb.Away(bus, identity)
}

// usbUnplugged tells whether the device is no longer there, or another in
// its place.
func (m *managedIslets) usbUnplugged(key, identity string) bool {
	return usbIdentity(m, key) != identity && !usbAway(m, key, identity)
}

// usbWaitsBack has a device being given wait for the USB VM that starts
// again (usbBack), unless taken back or of a former boot.
func (m *managedIslets) usbWaitsBack(id string, d *managedIslet, run uint64, key string, a usbAsk) {
	d.boot.mu.Lock()
	kept := d.boot.run.Load() == run && d.boot.giving[key] == a.identity
	if kept {
		delete(d.boot.giving, key)
		if d.boot.waiting == nil {
			d.boot.waiting = map[string]usbAsk{}
		}
		if _, ok := d.boot.waiting[key]; !ok && len(d.boot.waiting) < maxWaitingUSB {
			d.boot.waiting[key] = a
			log.Printf("managed islet %s: %s waits for the USB VM", id, key)
		}
	}
	d.boot.mu.Unlock()
	// Back meanwhile, before it waited.
	if kept && !usbAway(m, key, a.identity) {
		go m.giveWaiting(id, d)
	}
}

// usbBack gives, once the USB VM started again, what waited for it in the
// islets whose system is not waited for.
func (m *managedIslets) usbBack() {
	for id, d := range m.all() {
		d.boot.mu.Lock()
		waiting := len(d.boot.waiting) > 0
		d.boot.mu.Unlock()
		if waiting && d.ready.Load() && !m.waitsAnswer(context.Background(), id, d) {
			go m.giveWaiting(id, d)
		}
	}
}

func hostUSBOf(key string) (*agentv1.UsbDevice, error) {
	address, err := parseHostUSBAddress(strings.TrimPrefix(key, "host:"))
	if err != nil {
		return nil, err
	}
	return hostUSBDevice(hostUSBRoot, address)
}

// hostUSBChanged forgets the devices of the computer unplugged since they
// were asked, at an event of its kernel, and gives the islets that had one;
// nothing is read without one.
func (m *managedIslets) hostUSBChanged() map[string]*managedIslet {
	asked, had := map[string]string{}, map[string]*managedIslet{}
	holders := map[string]map[string]*managedIslet{}
	for id, d := range m.all() {
		d.boot.mu.Lock()
		for key := range d.boot.given {
			if holders[key] == nil {
				holders[key] = map[string]*managedIslet{}
			}
			holders[key][id] = d
		}
		for _, asks := range []map[string]usbAsk{d.boot.given, d.boot.waiting, d.boot.regiven} {
			for key, a := range asks {
				asked[key] = a.identity
			}
		}
		for _, devices := range []map[string]string{d.boot.giving, d.boot.usbFailed} {
			for key, identity := range devices {
				asked[key] = identity
			}
		}
		d.boot.mu.Unlock()
	}
	for key, identity := range asked {
		if !strings.HasPrefix(key, "host:") {
			continue
		}
		device, err := hostUSBOf(key)
		if errors.Is(err, errUnplugged) || err == nil && agentipc.HostUSBMark(hostUSBRoot, device.BusId) != identity {
			m.usbForget(key, identity)
			maps.Copy(had, holders[key])
		}
	}
	return had
}

// usbForget forgets a device unplugged, from every islet: what waits for
// it, what a relaunch would give again, its failure; never what was asked
// for another device since on the same socket. The lock of the USB VM may
// be held.
func (m *managedIslets) usbForget(key, identity string) {
	if m == nil {
		return
	}
	told := false
	for _, d := range m.all() {
		d.boot.mu.Lock()
		for _, asks := range []map[string]usbAsk{d.boot.given, d.boot.waiting, d.boot.regiven} {
			if a, ok := asks[key]; ok && a.identity == identity {
				delete(asks, key)
			}
		}
		if d.boot.giving[key] == identity {
			delete(d.boot.giving, key)
		}
		if failed, ok := d.boot.usbFailed[key]; ok && failed == identity {
			told = true
			delete(d.boot.usbFailed, key)
		}
		d.boot.mu.Unlock()
	}
	if told {
		m.tellFailures()
	}
}

// usbNotGiven tells a device the islet waited for and did not get, unless
// taken back or unplugged meanwhile.
func (m *managedIslets) usbNotGiven(d *managedIslet, run uint64, key, identity string) {
	d.boot.mu.Lock()
	failed := d.boot.run.Load() == run && d.boot.giving[key] == identity
	if failed {
		if d.boot.usbFailed == nil {
			d.boot.usbFailed = map[string]string{}
		}
		if failed = len(d.boot.usbFailed) < maxWaitingUSB; failed {
			d.boot.usbFailed[key] = identity
		}
	}
	d.boot.mu.Unlock()
	if !failed {
		return
	}
	// Read once recorded: unplugged at any moment, it does not stay.
	if m.usbUnplugged(key, identity) {
		m.usbForget(key, identity)
		return
	}
	m.tellFailures()
}

// usbName gives the reference of the device key names (agentipc.USBRef), by
// its name on its bus, false once another or none is there.
func usbName(m *managedIslets, key, identity string) (string, bool) {
	if usbIdentity(m, key) != identity {
		return "", false
	}
	if bus, ok := strings.CutPrefix(key, "usb:"); ok {
		return agentipc.USBRef(bus, identity), true
	}
	device, err := hostUSBOf(key)
	if err != nil {
		return "", false
	}
	return agentipc.USBRef(device.BusId, identity), true
}

// usbSettled ends the failure of a device, for every islet: given, taken
// back or waiting again.
func (m *managedIslets) usbSettled(key string) {
	if m == nil || key == "" {
		return
	}
	told := false
	for _, d := range m.all() {
		d.boot.mu.Lock()
		if _, failed := d.boot.usbFailed[key]; failed {
			told = true
		}
		delete(d.boot.usbFailed, key)
		delete(d.boot.giving, key)
		d.boot.mu.Unlock()
	}
	if told {
		m.tellFailures()
	}
}

func (m *managedIslets) tellFailures() {
	if boots := m.boots.Load(); boots != nil && boots.changed != nil {
		boots.changed()
	}
}

// failures gives, of the islets of person, those whose network could not be
// plugged and the USB devices still plugged that could not be given, each in
// order.
func (m *managedIslets) failures(person string) (networkless []string, usb []*agentv1.IsletUsbFailure) {
	if m == nil || person == "" {
		return nil, nil
	}
	for id, d := range m.all() {
		if d.owner != person {
			continue
		}
		d.boot.mu.Lock()
		if d.boot.networkFailed {
			networkless = append(networkless, id)
		}
		failed := maps.Clone(d.boot.usbFailed)
		d.boot.mu.Unlock()
		for key, identity := range failed {
			if name, plugged := usbName(m, key, identity); plugged {
				usb = append(usb, &agentv1.IsletUsbFailure{Islet: id, BusId: name, OfComputer: strings.HasPrefix(key, "host:")})
			}
		}
	}
	slices.Sort(networkless)
	slices.SortFunc(usb, func(a, b *agentv1.IsletUsbFailure) int {
		return strings.Compare(a.Islet+" "+a.BusId, b.Islet+" "+b.BusId)
	})
	return networkless, usb
}
