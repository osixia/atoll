// Package hostnm follows the NetworkManager of the computer while the
// computer keeps its cards (ARCHITECTURE.md 11.6.5): how it is connected,
// what keeps a tunnel from coming up, when its network changes, and the
// decisions of the policy osixia-atoll-agent applies there as it does in the
// network VM (ARCHITECTURE.md 8.5, 9.3, 11.6.3). It follows the signals of
// NetworkManager, without polling.
package hostnm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/wifisec"
)

const (
	nmName       = "org.freedesktop.NetworkManager"
	nmPath       = dbus.ObjectPath("/org/freedesktop/NetworkManager")
	nmDevices    = "/org/freedesktop/NetworkManager/Devices"
	nmDevice     = nmName + ".Device"
	nmWireless   = nmName + ".Device.Wireless"
	nmAP         = nmName + ".AccessPoint"
	nmActive     = nmName + ".Connection.Active"
	nmIP4        = nmName + ".IP4Config"
	nmConnection = nmName + ".Settings.Connection"
	propsIface   = "org.freedesktop.DBus.Properties"

	deviceEthernet = 1
	deviceWiFi     = 2

	// Device states: preparing to deactivating; activated.
	statePrepare      = 40
	stateActivated    = 100
	stateDeactivating = 110

	connectivityNone    = 1
	connectivityPortal  = 2
	connectivityLimited = 3
	connectivityFull    = 4

	// maxDevices bounds what is read of the devices: the bus is the system's,
	// but a list without end would only cost.
	maxDevices = 32
	// settle gathers the signals that come together: one reading for all.
	settle = 100 * time.Millisecond
)

// State is what the computer knows of its network.
type State struct {
	// Medium is netvm.Wired or netvm.WiFi, empty while the computer is not
	// connected, or by another way.
	Medium string
	// Diagnosis says what of the network keeps a tunnel from coming up,
	// empty when nothing does, in the words of the network VM.
	Diagnosis string
	// Uplink is what the tunnels depend on: it changes when the computer
	// joins another network, gets another address or gets out after a
	// portal.
	Uplink string
	// Address is the address of the card it goes out by, as a prefix, by
	// cable or Wi-Fi alone: another kind (a modem, the VPN of the computer)
	// has no local network.
	Address      string
	connectivity uint32
	ssid         string
}

// Watcher follows NetworkManager. Enforce gives the rules of the policy,
// false while they do not apply on the computer (its cards in the network
// VM, no Osixia Atoll session, no space open). Changed reports every
// change and whether Internet access just became available.
type Watcher struct {
	Enforce func() (netvm.Rules, bool)
	Changed func(internetRestored bool)
	// Listed is told when the networks in range it refuses change.
	Listed func()

	mu       sync.Mutex
	conn     *dbus.Conn
	state    State
	refusals []Refusal
	wake     chan struct{}
	once     sync.Once
}

// Refusal is a Wi-Fi network in range that the rules keep the computer
// from joining: WEP (Unsupported), or of a kind the policy forbids.
type Refusal struct {
	SSID        []byte
	Unsupported bool
}

// maxNetworks bounds the access points read and the refusals told.
const maxNetworks = 64

// Refusals are the networks in range the rules refuse, at the last reading;
// none while the rules do not apply.
func (w *Watcher) Refusals() []Refusal {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.refusals)
}

func (w *Watcher) init() { w.once.Do(func() { w.wake = make(chan struct{}, 1) }) }

// Wake asks for a reading, when the policy, the session or the holder of
// the cards changed.
func (w *Watcher) Wake() {
	w.init()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Medium is State.Medium of the last reading.
func (w *Watcher) Medium() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state.Medium
}

// Address is State.Address of the last reading.
func (w *Watcher) Address() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state.Address
}

// Diagnosis is State.Diagnosis of the last reading.
func (w *Watcher) Diagnosis() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state.Diagnosis
}

// PortalNetwork uses the same primary device as the connectivity test.
func (w *Watcher) PortalNetwork() netvm.PortalNetwork {
	w.mu.Lock()
	defer w.mu.Unlock()
	return netvm.PortalNetwork{Medium: w.state.Medium, SSID: w.state.ssid, Online: w.conn != nil && w.state.connectivity == connectivityFull}
}

// PortalPossible also covers a limited connection: the unprivileged
// supplementary test can find a sign-in page there.
func (w *Watcher) PortalPossible() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.conn != nil && (w.state.connectivity == connectivityPortal || w.state.connectivity == connectivityLimited)
}

// Connected includes a local network with no Internet test.
func (w *Watcher) Connected() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state.Uplink != "" && w.state.connectivity != connectivityPortal
}

// CheckConnectivity asks the same NetworkManager the watcher follows.
// Only a limited connection needs the unprivileged supplementary test.
func (w *Watcher) CheckConnectivity(ctx context.Context) bool {
	w.mu.Lock()
	conn := w.conn
	w.mu.Unlock()
	if conn == nil {
		return false
	}
	var result uint32
	err := conn.Object(nmName, nmPath).CallWithContext(ctx, nmName+".CheckConnectivity", dbus.FlagNoAutoStart).Store(&result)
	w.Wake()
	return err == nil && result == connectivityLimited
}

// Run follows NetworkManager until ctx ends, again after a loss of the bus
// or of NetworkManager; without it, the state stays empty.
func (w *Watcher) Run(ctx context.Context) {
	w.init()
	wait := time.Second
	for ctx.Err() == nil {
		err := w.watch(ctx)
		if ctx.Err() != nil {
			return
		}
		log.Printf("network of the computer: NetworkManager not followed: %v", err)
		w.list(nil)
		w.set(State{})
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

var errBusClosed = errors.New("system bus closed")

func (w *Watcher) watch(ctx context.Context) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	// The matches first: a change between the reading and the match would be
	// lost. The properties of NetworkManager and of its devices, never those
	// of the access points, whose signal changes all the time.
	for _, opts := range [][]dbus.MatchOption{
		{dbus.WithMatchSender(nmName), dbus.WithMatchObjectPath(nmPath), dbus.WithMatchInterface(propsIface), dbus.WithMatchMember("PropertiesChanged")},
		{dbus.WithMatchSender(nmName), dbus.WithMatchPathNamespace(nmDevices), dbus.WithMatchInterface(propsIface), dbus.WithMatchMember("PropertiesChanged")},
		{dbus.WithMatchSender(nmName), dbus.WithMatchInterface(nmDevice), dbus.WithMatchMember("StateChanged")},
		{dbus.WithMatchSender("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, nmName)},
	} {
		if err := conn.AddMatchSignalContext(ctx, opts...); err != nil {
			return err
		}
	}
	signals := make(chan *dbus.Signal, 32)
	conn.Signal(signals)
	w.mu.Lock()
	w.conn = conn
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.conn = nil
		w.mu.Unlock()
	}()
	w.read(ctx, conn)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-w.wake:
		case _, ok := <-signals:
			if !ok {
				return errBusClosed
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(settle):
			}
			if !drain(signals) {
				return errBusClosed
			}
		}
		w.read(ctx, conn)
	}
}

func drain(signals chan *dbus.Signal) bool {
	for {
		select {
		case _, ok := <-signals:
			if !ok {
				return false
			}
		default:
			return true
		}
	}
}

func (w *Watcher) set(s State) {
	w.mu.Lock()
	changed := s != w.state
	restored := s.connectivity == connectivityFull && w.state.connectivity != connectivityFull
	w.state = s
	w.mu.Unlock()
	if changed && w.Changed != nil {
		w.Changed(restored)
	}
}

// device is what is read of a device of NetworkManager.
type device struct {
	path        dbus.ObjectPath
	kind, state uint32
	autoconnect bool
	// Of a Wi-Fi device joining or joined: its access point, and the network
	// of its connection.
	ap     map[string]dbus.Variant
	ssid   []byte
	active dbus.ObjectPath
}

// read reads NetworkManager, applies the rules of the policy if they apply,
// and keeps the state.
func (w *Watcher) read(ctx context.Context, conn *dbus.Conn) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nm, err := getAll(ctx, conn, nmPath, nmName)
	if err != nil {
		w.list(nil)
		w.set(State{})
		return
	}
	devices := readDevices(ctx, conn)
	var refusals []Refusal
	if w.Enforce != nil {
		if r, ok := w.Enforce(); ok {
			enforce(ctx, conn, r, nm, devices)
			refusals = refused(ctx, conn, r, devices)
		}
	}
	w.list(refusals)
	w.set(state(ctx, conn, nm, devices))
}

func (w *Watcher) list(refusals []Refusal) {
	w.mu.Lock()
	changed := !slices.EqualFunc(refusals, w.refusals, func(a, b Refusal) bool {
		return bytes.Equal(a.SSID, b.SSID) && a.Unsupported == b.Unsupported
	})
	w.refusals = refusals
	w.mu.Unlock()
	if changed && w.Listed != nil {
		w.Listed()
	}
}

// refused lists the networks in range of the Wi-Fi devices that the rules
// refuse, one per name, in the order of the names: refused when one of its
// access points is, unsupported when all of those refused are WEP.
func refused(ctx context.Context, conn *dbus.Conn, r netvm.Rules, devices []device) []Refusal {
	byName := map[string]*Refusal{}
	read := 0
	for _, d := range devices {
		if d.kind != deviceWiFi {
			continue
		}
		var paths []dbus.ObjectPath
		if conn.Object(nmName, d.path).CallWithContext(ctx, nmWireless+".GetAllAccessPoints", 0).Store(&paths) != nil {
			continue
		}
		for _, p := range paths {
			if read == maxNetworks {
				break
			}
			read++
			ap, err := getAll(ctx, conn, p, nmAP)
			if err != nil {
				continue
			}
			ssid := value[[]byte](ap, "Ssid")
			if len(ssid) == 0 || len(ssid) > 32 {
				continue
			}
			flags, wpa, rsn := value[uint32](ap, "Flags"), value[uint32](ap, "WpaFlags"), value[uint32](ap, "RsnFlags")
			if Forbidden(r, ssid, flags, wpa, rsn) == "" {
				continue
			}
			wep := wifisec.WEP(flags, wpa, rsn)
			if f, ok := byName[string(ssid)]; ok {
				f.Unsupported = f.Unsupported && wep
				continue
			}
			byName[string(ssid)] = &Refusal{SSID: slices.Clone(ssid), Unsupported: wep}
		}
	}
	var list []Refusal
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		list = append(list, *byName[name])
	}
	return list
}

func readDevices(ctx context.Context, conn *dbus.Conn) []device {
	var paths []dbus.ObjectPath
	if err := conn.Object(nmName, nmPath).CallWithContext(ctx, nmName+".GetDevices", 0).Store(&paths); err != nil {
		return nil
	}
	if len(paths) > maxDevices {
		paths = paths[:maxDevices]
	}
	var list []device
	for _, p := range paths {
		props, err := getAll(ctx, conn, p, nmDevice)
		if err != nil {
			continue
		}
		d := device{path: p, kind: value[uint32](props, "DeviceType"), state: value[uint32](props, "State"),
			autoconnect: value[bool](props, "Autoconnect"), active: value[dbus.ObjectPath](props, "ActiveConnection")}
		if d.kind == deviceWiFi && d.state >= statePrepare && d.state <= stateActivated {
			if wireless, err := getAll(ctx, conn, p, nmWireless); err == nil {
				if ap := value[dbus.ObjectPath](wireless, "ActiveAccessPoint"); ap != "" && ap != "/" {
					d.ap, _ = getAll(ctx, conn, ap, nmAP)
				}
			}
			d.ssid = value[[]byte](d.ap, "Ssid")
			if len(d.ssid) == 0 {
				// A hidden network: its name is in its connection.
				d.ssid = connectionSSID(ctx, conn, d.active)
			}
		}
		list = append(list, d)
	}
	return list
}

// connectionSSID is the network of the active connection path, nil if
// unknown.
func connectionSSID(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath) []byte {
	if path == "" || path == "/" {
		return nil
	}
	active, err := getAll(ctx, conn, path, nmActive)
	if err != nil {
		return nil
	}
	setting := value[dbus.ObjectPath](active, "Connection")
	if setting == "" || setting == "/" {
		return nil
	}
	var settings map[string]map[string]dbus.Variant
	if conn.Object(nmName, setting).CallWithContext(ctx, nmConnection+".GetSettings", 0).Store(&settings) != nil {
		return nil
	}
	return value[[]byte](settings["802-11-wireless"], "ssid")
}

// enforce turns off what the rules forbid: the Wi-Fi, the cables, and the
// Wi-Fi network joined or being joined when its kind is forbidden. A device
// disconnected no longer joins by itself until the person chooses a
// network: no loop of joins and refusals.
func enforce(ctx context.Context, conn *dbus.Conn, r netvm.Rules, nm map[string]dbus.Variant, devices []device) {
	if r.ForbidWiFi && value[bool](nm, "WirelessEnabled") {
		log.Print("network of the computer: the Wi-Fi turned off, forbidden by the policy")
		if err := conn.Object(nmName, nmPath).CallWithContext(ctx, propsIface+".Set", 0, nmName, "WirelessEnabled", dbus.MakeVariant(false)).Err; err != nil {
			log.Printf("network of the computer: Wi-Fi: %v", err)
		}
	}
	for _, d := range devices {
		switch {
		case d.kind == deviceEthernet && r.ForbidCable:
			if d.autoconnect {
				if err := conn.Object(nmName, d.path).CallWithContext(ctx, propsIface+".Set", 0, nmDevice, "Autoconnect", dbus.MakeVariant(false)).Err; err != nil {
					log.Printf("network of the computer: cable: %v", err)
				}
			}
			if d.state >= statePrepare && d.state < stateDeactivating {
				log.Print("network of the computer: a cable disconnected, forbidden by the policy")
				disconnect(ctx, conn, d.path)
			}
		case d.kind == deviceWiFi && d.ap != nil:
			flags, wpa, rsn := value[uint32](d.ap, "Flags"), value[uint32](d.ap, "WpaFlags"), value[uint32](d.ap, "RsnFlags")
			if why := Forbidden(r, d.ssid, flags, wpa, rsn); why != "" {
				log.Printf("network of the computer: Wi-Fi left, %s", why)
				disconnect(ctx, conn, d.path)
			}
		}
	}
}

func disconnect(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath) {
	err := conn.Object(nmName, path).CallWithContext(ctx, nmDevice+".Disconnect", 0).Err
	var dbusErr dbus.Error
	if err != nil && !(errors.As(err, &dbusErr) && strings.HasSuffix(dbusErr.Name, ".NotActive")) {
		log.Printf("network of the computer: disconnect: %v", err)
	}
}

// Forbidden tells why the rules forbid the Wi-Fi network ssid of these
// access point flags, empty when they do not; as the network VM decides
// (ARCHITECTURE.md 9.5, 11.6.3): WEP never, open and weak networks when
// forbidden, a network that bears the name of a Wi-Fi of the organisation
// with another security, and with « only the Wi-Fi of the organisation »
// every other one.
func Forbidden(r netvm.Rules, ssid []byte, flags, wpa, rsn uint32) string {
	security := wifisec.Security(flags, wpa, rsn)
	org, sameName := false, false
	for _, o := range r.OrgWiFis {
		if bytes.Equal(o.SSID, ssid) {
			sameName = true
			org = org || o.Security == security
		}
	}
	switch {
	case wifisec.WEP(flags, wpa, rsn):
		return "WEP, never joined"
	case sameName && !org:
		return "the name of a Wi-Fi of the organisation with another security"
	case r.OnlyOrg && !org:
		return "not a Wi-Fi of the organisation"
	case r.ForbidOpen && security == netvmv1.Security_SECURITY_OPEN:
		return "open, forbidden by the policy"
	case r.ForbidWeak && security == netvmv1.Security_SECURITY_PERSONAL && wifisec.Weak(wpa, rsn):
		return "of weak security, forbidden by the policy"
	}
	return ""
}

// state reads how the computer is connected, from its primary connection.
func state(ctx context.Context, conn *dbus.Conn, nm map[string]dbus.Variant, cards []device) State {
	connectivity := value[uint32](nm, "Connectivity")
	primary := value[dbus.ObjectPath](nm, "PrimaryConnection")
	if primary == "" || primary == "/" {
		return State{Diagnosis: "Cet ordinateur n’est connecté à aucun réseau."}
	}
	active, err := getAll(ctx, conn, primary, nmActive)
	if err != nil {
		return State{Diagnosis: "Cet ordinateur n’est connecté à aucun réseau."}
	}
	s := State{connectivity: connectivity}
	// By the card it goes out by: another kind (a modem, a bridge) is
	// neither, the islets kept from one way closed in doubt.
	if devices := value[[]dbus.ObjectPath](active, "Devices"); len(devices) > 0 {
		if props, err := getAll(ctx, conn, devices[0], nmDevice); err == nil {
			switch value[uint32](props, "DeviceType") {
			case deviceEthernet:
				s.Medium = netvm.Wired
			case deviceWiFi:
				s.Medium = netvm.WiFi
				for _, d := range cards {
					if d.path == devices[0] && d.active == primary && len(d.ssid) <= 32 {
						s.ssid = string(d.ssid)
						break
					}
				}
			}
		}
	}
	var gateway string
	var addresses, resolvers []string
	if path := value[dbus.ObjectPath](active, "Ip4Config"); path != "" && path != "/" {
		if ip4, err := getAll(ctx, conn, path, nmIP4); err == nil {
			gateway = value[string](ip4, "Gateway")
			data := value[[]map[string]dbus.Variant](ip4, "AddressData")
			addresses = addressesOf(data)
			s.Address = localAddress(s.Medium, data)
			resolvers = addressesOf(value[[]map[string]dbus.Variant](ip4, "NameserverData"))
		}
	}
	switch {
	case connectivity == connectivityPortal:
		s.Diagnosis = "Le réseau demande de se connecter sur sa page."
	case gateway == "", connectivity == connectivityNone, connectivity == connectivityLimited:
		s.Diagnosis = "Le réseau ne donne pas accès à Internet."
	}
	s.Uplink = fmt.Sprint(primary, s.Medium, addresses, gateway, resolvers, connectivity)
	return s
}

// localAddress is State.Address, from the addresses of the connection.
func localAddress(medium string, data []map[string]dbus.Variant) string {
	if medium == "" || len(data) == 0 {
		return ""
	}
	return fmt.Sprintf("%s/%d", value[string](data[0], "address"), value[uint32](data[0], "prefix"))
}

func addressesOf(data []map[string]dbus.Variant) []string {
	var list []string
	for i, d := range data {
		if i == 8 {
			break
		}
		list = append(list, value[string](d, "address"))
	}
	return list
}

func getAll(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
	var props map[string]dbus.Variant
	err := conn.Object(nmName, path).CallWithContext(ctx, propsIface+".GetAll", 0, iface).Store(&props)
	return props, err
}

// value reads a property of the type wanted, its zero value otherwise.
func value[T any](m map[string]dbus.Variant, key string) T {
	var zero T
	v, ok := m[key]
	if !ok {
		return zero
	}
	t, ok := v.Value().(T)
	if !ok {
		return zero
	}
	return t
}
