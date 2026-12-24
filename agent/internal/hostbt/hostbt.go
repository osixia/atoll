// Package hostbt enforces the Bluetooth policy and makes osixia-atoll-agent
// the pairing agent of BlueZ while the computer keeps its Bluetooth
// (ARCHITECTURE.md 10.4, 11.6.5), during an Osixia Atoll session only.
// It accepts only a pairing the person started from Osixia Atoll, for that
// device, which the rules do not refuse. Out of the session it withdraws,
// and BlueZ goes back to the agent it had before, that of the other desktop
// of the Linux.
package hostbt

import (
	"context"
	"errors"
	"log"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/contracts/devices"
)

const (
	bluezName     = "org.bluez"
	bluezDevice   = "org.bluez.Device1"
	adapter       = "org.bluez.Adapter1"
	properties    = "org.freedesktop.DBus.Properties"
	objectManager = "org.freedesktop.DBus.ObjectManager"
	agentPath     = dbus.ObjectPath("/net/osixia/atoll/HostBluetoothAgent")
	agentIface    = "org.bluez.Agent1"
	agentManager  = "org.bluez.AgentManager1"
	rejected      = "org.bluez.Error.Rejected"
	// DisplayYesNo keeps the codes of keyboards, which a device would skip
	// with NoInputNoOutput; speakers and mice pair without one either way.
	capability = "DisplayYesNo"
	// pairingFor bounds a pairing the interface started and did not end.
	pairingFor = 2 * time.Minute
	maxObjects = 1024
)

// Refusals, in the words of the person.
var (
	errNotNow   = errors.New("Le jumelage n’est pas possible pour le moment. Réessayez dans quelques secondes.")
	errUnknown  = errors.New("Périphérique introuvable. Relancez la recherche.")
	errRefused  = errors.New("Ce périphérique n’est pas autorisé sur cet ordinateur.")
	errAddress  = errors.New("Adresse de périphérique invalide.")
	needsCode   = "Ce périphérique demande un code de jumelage, qu’Osixia Atoll ne sait pas encore afficher."
	addressForm = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)
	adapterPath = regexp.MustCompile(`^/org/bluez/hci[0-9]{1,5}$`)
)

// Agent is the pairing agent. Enabled tells whether it serves now (the
// computer keeps its Bluetooth, an Osixia Atoll session is open); Refuse,
// whether the rules refuse a device by its address and icon.
type Agent struct {
	Enabled func() bool
	Locked  func() bool
	// Forbidden keeps all adapters off while Enabled. A lifted ban never
	// turns a radio back on for the person.
	Forbidden func() bool
	Refuse    func(address, icon string) bool

	mu         sync.Mutex
	conn       *dbus.Conn
	registered bool
	revision   uint64
	// pairing are the devices the person is pairing, by path, with the
	// reason the agent rejected the pairing, and its end.
	pairing map[dbus.ObjectPath]*pairing
	wake    chan struct{}
	once    sync.Once
}

type pairing struct {
	// icon tells the kind of the device, for the audit journal.
	icon   string
	reason string
	until  time.Time
}

func (a *Agent) init() {
	a.once.Do(func() {
		a.wake = make(chan struct{}, 1)
		a.pairing = map[dbus.ObjectPath]*pairing{}
	})
}

// Wake follows a change of session, policy or holder of the Bluetooth.
func (a *Agent) Wake() {
	a.init()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// Run serves until ctx ends, again after a loss of the bus; it registers
// with BlueZ while Enabled, again when BlueZ restarts, and withdraws
// otherwise.
func (a *Agent) Run(ctx context.Context) {
	a.init()
	wait := time.Second
	for ctx.Err() == nil {
		err := a.serve(ctx)
		if ctx.Err() != nil {
			return
		}
		log.Printf("Bluetooth of the computer: pairing agent: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

func (a *Agent) serve(ctx context.Context) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer func() {
		a.mu.Lock()
		a.conn, a.registered = nil, false
		clear(a.pairing)
		a.mu.Unlock()
		conn.Close()
	}()
	if err := conn.Export(handler{a}, agentPath, agentIface); err != nil {
		return err
	}
	signals := make(chan *dbus.Signal, 8)
	conn.Signal(signals)
	for _, match := range [][]dbus.MatchOption{
		{dbus.WithMatchSender("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, bluezName)},
		{dbus.WithMatchSender(bluezName), dbus.WithMatchInterface(objectManager), dbus.WithMatchMember("InterfacesAdded")},
		{dbus.WithMatchSender(bluezName), dbus.WithMatchInterface(properties), dbus.WithMatchMember("PropertiesChanged"), dbus.WithMatchArg(0, adapter)},
	} {
		if err := conn.AddMatchSignalContext(ctx, match...); err != nil {
			return err
		}
	}
	a.mu.Lock()
	a.conn = conn
	a.mu.Unlock()
	var retry <-chan time.Time
	a.Wake()
	for {
		select {
		case <-ctx.Done():
			a.withdraw(conn)
			return nil
		case <-a.wake:
		case <-retry:
		case s, ok := <-signals:
			if !ok {
				return errors.New("system bus closed")
			}
			if s.Name == "org.freedesktop.DBus.NameOwnerChanged" && s.Sender == "org.freedesktop.DBus" && len(s.Body) == 3 && s.Body[0] == bluezName {
				// BlueZ restarted or gone: previous pairings are over.
				a.mu.Lock()
				a.registered = false
				clear(a.pairing)
				a.mu.Unlock()
			} else if !powerChanged(s) {
				continue
			}
		}
		retry = nil
		if a.pairingPermission() == errRefused {
			a.mu.Lock()
			clear(a.pairing)
			a.mu.Unlock()
			if err := a.powerOff(ctx, conn); err != nil {
				log.Printf("Bluetooth of the computer: could not turn off: %v", err)
				retry = time.After(5 * time.Second)
			}
		}
		a.reconcile(ctx, conn)
	}
}

// Only an adapter arriving or turning on needs another reading. A signal
// never supplies the target of an operation on the system bus.
func powerChanged(s *dbus.Signal) bool {
	switch {
	case s.Name == objectManager+".InterfacesAdded" && len(s.Body) == 2:
		interfaces, _ := s.Body[1].(map[string]map[string]dbus.Variant)
		_, found := interfaces[adapter]
		return found
	case s.Name == properties+".PropertiesChanged" && len(s.Body) == 3 && s.Body[0] == adapter:
		changed, _ := s.Body[1].(map[string]dbus.Variant)
		invalid, _ := s.Body[2].([]string)
		return changed["Powered"].Value() == true || slices.Contains(invalid, "Powered")
	}
	return false
}

// Outside the session, leave the adapters alone. While the policy
// forbids Bluetooth, refuse pairings even before BlueZ turns it off.
func (a *Agent) pairingPermission() error {
	if a.Enabled == nil || !a.Enabled() || a.Locked != nil && a.Locked() {
		return errNotNow
	}
	if a.Forbidden != nil && a.Forbidden() {
		return errRefused
	}
	return nil
}

// powerOff shares the pairing agent's connection. Recheck the session
// and policy after reading BlueZ, and before each write.
func (a *Agent) powerOff(ctx context.Context, conn *dbus.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var all map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := conn.Object(bluezName, "/").CallWithContext(ctx, objectManager+".GetManagedObjects", dbus.FlagNoAutoStart).Store(&all); err != nil {
		var e dbus.Error
		if errors.As(err, &e) && (e.Name == "org.freedesktop.DBus.Error.NameHasNoOwner" || e.Name == "org.freedesktop.DBus.Error.ServiceUnknown") {
			return nil // NameOwnerChanged will tell when BlueZ starts.
		}
		return err
	}
	if len(all) > maxObjects {
		return errUnknown
	}
	var result error
	for path, ifaces := range all {
		if ifaces[adapter]["Powered"].Value() != true || !adapterPath.MatchString(string(path)) {
			continue
		}
		if a.pairingPermission() != errRefused {
			break
		}
		if err := conn.Object(bluezName, path).CallWithContext(ctx, properties+".Set", dbus.FlagNoAutoStart, adapter, "Powered", dbus.MakeVariant(false)).Err; err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

// reconcile registers the agent, by default too, while it serves, and
// withdraws it otherwise.
func (a *Agent) reconcile(ctx context.Context, conn *dbus.Conn) {
	want := a.Enabled != nil && a.Enabled()
	a.mu.Lock()
	registered := a.registered
	a.mu.Unlock()
	switch {
	case want && !registered:
		manager := conn.Object(bluezName, "/org/bluez")
		err := manager.CallWithContext(ctx, agentManager+".RegisterAgent", 0, agentPath, capability).Err
		var dbusErr dbus.Error
		if err != nil && !(errors.As(err, &dbusErr) && dbusErr.Name == "org.bluez.Error.AlreadyExists") {
			// BlueZ absent: tried again when it comes.
			return
		}
		if err := manager.CallWithContext(ctx, agentManager+".RequestDefaultAgent", 0, agentPath).Err; err != nil {
			log.Printf("Bluetooth of the computer: default pairing agent: %v", err)
		}
		a.mu.Lock()
		a.registered = true
		a.mu.Unlock()
		log.Print("Bluetooth of the computer: pairing agent registered")
	case !want && registered:
		a.withdraw(conn)
	}
}

func (a *Agent) withdraw(conn *dbus.Conn) {
	a.mu.Lock()
	registered := a.registered
	a.registered = false
	clear(a.pairing)
	a.mu.Unlock()
	if !registered {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Object(bluezName, "/org/bluez").CallWithContext(ctx, agentManager+".UnregisterAgent", 0, agentPath).Err; err != nil {
		log.Printf("Bluetooth of the computer: pairing agent withdrawn: %v", err)
		return
	}
	log.Print("Bluetooth of the computer: pairing agent withdrawn")
}

// Revoke invalidates pending requests immediately, even across a quick
// unlock. Keep the agent registered so other pairings remain refused.
func (a *Agent) Revoke() {
	a.init()
	a.mu.Lock()
	a.revision++
	conn := a.conn
	for path, w := range a.pairing {
		delete(a.pairing, path)
		if conn != nil && time.Now().Before(w.until) {
			conn.Object(bluezName, path).Go(bluezDevice+".CancelPairing", dbus.FlagNoReplyExpected, nil)
		}
	}
	a.mu.Unlock()
}

// audit writes a decision on a device of icon in the audit journal
// (ARCHITECTURE.md 13.2): its kind alone, a Bluetooth device declaring no
// serial number. The same one asked again and again is grouped.
func audit(icon, decision, reason string) {
	mdmjournal.LogDeviceRepeated(mdmjournal.DeviceDecision{Bus: devices.BusBluetooth, Kind: devices.BluetoothKind(icon),
		Target: mdmjournal.TargetComputer, Decision: decision, Reason: reason})
}

// auditRefusal is audit for err, which refused to pair a device of icon:
// the lock, or the rules; nothing for an agent that does not serve.
func (a *Agent) auditRefusal(icon string, err error) {
	switch {
	case err == errRefused:
		audit(icon, mdmjournal.DeviceRefused, mdmjournal.ReasonRules)
	case a.Enabled != nil && a.Enabled() && a.Locked != nil && a.Locked():
		audit(icon, mdmjournal.DeviceRefused, mdmjournal.ReasonLocked)
	}
}

// Start tells that the person pairs the device address from Osixia Atoll:
// refused while the agent does not serve, for a device BlueZ does not know,
// or one the rules refuse, read from BlueZ itself. Its decision is written
// here, never at End: the interface could leave that out, and BlueZ asks
// nothing for some devices.
func (a *Agent) Start(ctx context.Context, address string) error {
	a.init()
	if !addressForm.MatchString(address) {
		return errAddress
	}
	if err := a.pairingPermission(); err != nil {
		a.auditRefusal("", err)
		return err
	}
	a.mu.Lock()
	conn, registered, revision := a.conn, a.registered, a.revision
	a.mu.Unlock()
	if conn == nil || !registered {
		return errNotNow
	}
	path, icon, err := find(ctx, conn, address)
	if err != nil {
		return err
	}
	if err := a.pairingPermission(); err != nil {
		a.auditRefusal(icon, err)
		return err
	}
	if a.Refuse != nil && a.Refuse(address, icon) {
		a.auditRefusal(icon, errRefused)
		return errRefused
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if conn != a.conn || !a.registered || revision != a.revision || a.Locked != nil && a.Locked() {
		return errNotNow
	}
	for p, w := range a.pairing {
		if time.Now().After(w.until) {
			delete(a.pairing, p)
		}
	}
	a.pairing[path] = &pairing{icon: icon, until: time.Now().Add(pairingFor)}
	audit(icon, mdmjournal.DeviceUsed, mdmjournal.ReasonPerson)
	return nil
}

// End tells that the pairing of address ended, and gives the reason the
// agent rejected it, empty if it did not.
func (a *Agent) End(ctx context.Context, address string) string {
	a.init()
	if !addressForm.MatchString(address) {
		return errNotNow.Error()
	}
	a.mu.Lock()
	conn := a.conn
	a.mu.Unlock()
	if conn == nil {
		return errNotNow.Error()
	}
	path, _, err := find(ctx, conn, address)
	if err != nil {
		return errNotNow.Error()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	w := a.pairing[path]
	delete(a.pairing, path)
	if w == nil || !time.Now().Before(w.until) || a.Locked != nil && a.Locked() {
		return errNotNow.Error()
	}
	return w.reason
}

// find gives the path and icon of the device address that BlueZ knows.
func find(ctx context.Context, conn *dbus.Conn, address string) (dbus.ObjectPath, string, error) {
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := conn.Object(bluezName, "/").CallWithContext(ctx, objectManager+".GetManagedObjects", 0).Store(&objects); err != nil {
		return "", "", errNotNow
	}
	if len(objects) > maxObjects {
		return "", "", errUnknown
	}
	for path, ifaces := range objects {
		d, ok := ifaces[bluezDevice]
		if !ok {
			continue
		}
		if a, _ := d["Address"].Value().(string); a == address {
			icon, _ := d["Icon"].Value().(string)
			return path, icon, nil
		}
	}
	return "", "", errUnknown
}

func (a *Agent) isPairing(device dbus.ObjectPath) bool {
	if a.pairingPermission() != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	w, ok := a.pairing[device]
	return ok && time.Now().Before(w.until)
}

func (a *Agent) reject(device dbus.ObjectPath, reason string) *dbus.Error {
	a.mu.Lock()
	if w, ok := a.pairing[device]; ok {
		if w.reason == "" {
			audit(w.icon, mdmjournal.DeviceRefused, mdmjournal.ReasonFailed)
		}
		w.reason = reason
	}
	a.mu.Unlock()
	return dbus.NewError(rejected, []any{reason})
}

// handler is the org.bluez.Agent1 object BlueZ calls.
type handler struct{ a *Agent }

func (h handler) Release() *dbus.Error {
	h.a.mu.Lock()
	h.a.registered = false
	h.a.mu.Unlock()
	return nil
}

func (h handler) Cancel() *dbus.Error { return nil }

// RequestAuthorization asks to accept a pairing without code: accepted only
// for the device the person is pairing.
func (h handler) RequestAuthorization(device dbus.ObjectPath) *dbus.Error {
	if h.a.isPairing(device) {
		return nil
	}
	log.Printf("Bluetooth of the computer: pairing of %s not asked for, rejected", device)
	return dbus.NewError(rejected, []any{"Jumelage non demandé."})
}

// AuthorizeService asks to accept a connection of a device not trusted yet:
// accepted only while the person pairs it.
func (h handler) AuthorizeService(device dbus.ObjectPath, _ string) *dbus.Error {
	if h.a.isPairing(device) {
		return nil
	}
	return dbus.NewError(rejected, []any{"Périphérique non autorisé."})
}

// The codes, compared or typed, wait for a question to the person.
func (h handler) RequestConfirmation(device dbus.ObjectPath, _ uint32) *dbus.Error {
	return h.a.reject(device, needsCode)
}
func (h handler) RequestPinCode(device dbus.ObjectPath) (string, *dbus.Error) {
	return "", h.a.reject(device, needsCode)
}
func (h handler) RequestPasskey(device dbus.ObjectPath) (uint32, *dbus.Error) {
	return 0, h.a.reject(device, needsCode)
}
func (h handler) DisplayPinCode(device dbus.ObjectPath, _ string) *dbus.Error {
	return h.a.reject(device, needsCode)
}

// DisplayPasskey expects no answer: the pairing is cancelled instead of
// waiting for a code no one sees.
func (h handler) DisplayPasskey(device dbus.ObjectPath, _ uint32, _ uint16) *dbus.Error {
	h.a.reject(device, needsCode)
	h.a.mu.Lock()
	conn := h.a.conn
	h.a.mu.Unlock()
	if conn != nil {
		go conn.Object(bluezName, device).Call(bluezDevice+".CancelPairing", 0)
	}
	return nil
}
