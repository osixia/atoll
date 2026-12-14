package hostsettings

import (
	"bytes"
	"encoding/hex"
	"errors"
	"log"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/ui/internal/settings"
)

// NetworkManager, read and changed as the session account: polkit lets the
// active local session control the network. In the target, these changes go
// through the agent (ARCHITECTURE.md 9 and 10).
const (
	nmName        = "org.freedesktop.NetworkManager"
	nmPath        = "/org/freedesktop/NetworkManager"
	nmDevice      = nmName + ".Device"
	nmWired       = nmName + ".Device.Wired"
	nmWireless    = nmName + ".Device.Wireless"
	nmAccessPoint = nmName + ".AccessPoint"
	nmActive      = nmName + ".Connection.Active"
	nmSettings    = "/org/freedesktop/NetworkManager/Settings"
)

// NetworkManager device types, states and connectivity.
const (
	deviceEthernet = 1
	deviceWiFi     = 2

	deviceUnmanaged    = 10
	deviceUnavailable  = 20
	deviceDisconnected = 30
	deviceActivated    = 100
	deviceDeactivating = 110

	stateConnecting = 40

	connectivityNone    = 1
	connectivityPortal  = 2
	connectivityLimited = 3
	connectivityFull    = 4
)

// Access point security flags.
const (
	apPrivacy  = 0x1
	keyPSK     = 0x100
	key8021X   = 0x200
	keySAE     = 0x400
	keyOWE     = 0x800
	keyOWETM   = 0x1000
	keyEAP3192 = 0x2000
)

const (
	nmUnavailable = "Réseau du poste indisponible."
	noWiFiAdapter = "Pas de Wi-Fi sur cet ordinateur."
	noEthernet    = "Aucune prise réseau sur cet ordinateur."
	needsLogin    = "Ce réseau d’entreprise demande votre identifiant."
)

// nmDeviceInfo is a NetworkManager device and the properties used here.
type nmDeviceInfo struct {
	path       dbus.ObjectPath
	kind       uint32
	iface      string
	state      uint32
	managed    bool
	autoconn   bool
	carrier    bool
	connection string
	activeAP   dbus.ObjectPath
	// lastScan is when the Wi-Fi device last found the networks, in
	// milliseconds since the start of the system.
	lastScan int64
	active   dbus.ObjectPath
}

// network is what the interface shows of NetworkManager, plus what the
// network level of the bar needs.
type network struct {
	settings.Snapshot
	online     bool
	connecting bool
	wifiDevice dbus.ObjectPath
	// lastScan is when the Wi-Fi device last found the networks.
	lastScan int64
	// wifiActive is the active connection of the Wi-Fi device, if any.
	wifiActive dbus.ObjectPath
	// access points by network ID, the strongest first.
	accessPoints map[string]dbus.ObjectPath
	// Ethernet devices by interface name.
	ethernetPaths map[string]dbus.ObjectPath
	// limited is the primary connection when NetworkManager finds it
	// limited: maybe a captive portal its test missed (portal.go).
	limited dbus.ObjectPath
}

func readNetwork(conn *dbus.Conn) (network, error) {
	nm, err := getAll(conn, nmName, nmPath, nmName)
	if err != nil {
		return network{}, err
	}
	var paths []dbus.ObjectPath
	if err := conn.Object(nmName, nmPath).Call(nmName+".GetDevices", 0).Store(&paths); err != nil {
		return network{}, err
	}
	n := network{accessPoints: map[string]dbus.ObjectPath{}, ethernetPaths: map[string]dbus.ObjectPath{}}
	n.Networks = []settings.Network{}
	n.Ethernet = []settings.EthernetInterface{}
	n.Tunnels = []settings.Tunnel{}
	var wifi *nmDeviceInfo
	for _, p := range paths {
		d, err := readDevice(conn, p)
		if err != nil || !d.managed {
			continue
		}
		switch d.kind {
		case deviceEthernet:
			n.Ethernet = append(n.Ethernet, ethernet(d))
			n.ethernetPaths[d.iface] = d.path
		case deviceWiFi:
			if wifi == nil {
				wifi = &d
			}
		}
	}
	if len(n.Ethernet) == 0 {
		n.EthernetError = noEthernet
	}
	enabled, hardware := value[bool](nm, "WirelessEnabled"), value[bool](nm, "WirelessHardwareEnabled")
	n.WiFiRadio = settings.WiFiRadio{Present: wifi != nil, Enabled: enabled && hardware, HardwareEnabled: hardware,
		CanEnable: wifi != nil && hardware && !enabled, CanDisable: wifi != nil && enabled}
	if wifi == nil {
		n.NetworkError = noWiFiAdapter
	} else {
		n.wifiDevice, n.wifiActive, n.lastScan = wifi.path, wifi.active, wifi.lastScan
		saved := savedConnections(conn)
		n.SavedNetworks = savedNetworks(saved)
		if n.WiFiRadio.Enabled {
			n.Networks = readAccessPoints(conn, *wifi, n.accessPoints, saved)
			settings.MarkLookalikes(n.Networks, n.SavedNetworks)
		}
	}
	connectivity := value[uint32](nm, "Connectivity")
	state := value[uint32](nm, "State")
	n.online = connectivity == connectivityFull || connectivity == connectivityLimited || (connectivity == 0 && state >= 70)
	n.connecting = state == stateConnecting
	n.Internet = map[uint32]string{connectivityNone: "none", connectivityPortal: "portal", connectivityLimited: "limited", connectivityFull: "full"}[connectivity]
	if connectivity == connectivityPortal {
		n.Portal = settings.Portal{Detected: true, Network: primaryName(conn, value[dbus.ObjectPath](nm, "PrimaryConnection"))}
	} else if connectivity == connectivityLimited {
		n.limited = value[dbus.ObjectPath](nm, "PrimaryConnection")
	}
	return n, nil
}

func readDevice(conn *dbus.Conn, path dbus.ObjectPath) (nmDeviceInfo, error) {
	p, err := getAll(conn, nmName, path, nmDevice)
	if err != nil {
		return nmDeviceInfo{}, err
	}
	d := nmDeviceInfo{path: path, kind: value[uint32](p, "DeviceType"), iface: value[string](p, "Interface"),
		state: value[uint32](p, "State"), managed: value[bool](p, "Managed"), autoconn: value[bool](p, "Autoconnect")}
	// veth and other virtual interfaces report the Ethernet type: only real
	// devices with a driver other than veth are shown.
	if d.kind == deviceEthernet && (value[string](p, "Driver") == "veth" || !value[bool](p, "Real")) {
		d.managed = false
	}
	if active := value[dbus.ObjectPath](p, "ActiveConnection"); active != "/" && active != "" {
		d.active = active
		if a, err := getAll(conn, nmName, active, nmActive); err == nil {
			d.connection = value[string](a, "Id")
		}
	}
	switch d.kind {
	case deviceEthernet:
		if w, err := getAll(conn, nmName, path, nmWired); err == nil {
			d.carrier = value[bool](w, "Carrier")
		}
	case deviceWiFi:
		if w, err := getAll(conn, nmName, path, nmWireless); err == nil {
			d.activeAP = value[dbus.ObjectPath](w, "ActiveAccessPoint")
			d.lastScan = value[int64](w, "LastScan")
		}
	}
	return d, nil
}

func ethernet(d nmDeviceInfo) settings.EthernetInterface {
	e := settings.EthernetInterface{Name: d.iface, Connection: d.connection, Carrier: d.carrier, Managed: true, CanToggle: true,
		Connected: d.state == deviceActivated}
	// NetworkManager has no per-device switch: a device the user
	// disconnected stops connecting by itself until enabled again.
	e.Enabled = d.autoconn || d.state > deviceDisconnected && d.state < deviceDeactivating
	if e.Connection == "" {
		e.Connection = "Connexion filaire"
	}
	switch {
	case d.state == deviceActivated:
		e.Status = "Connecté"
	case d.state > deviceDisconnected && d.state < deviceActivated:
		e.Status = "Connexion…"
	case !d.carrier:
		e.Status = "Câble débranché"
	case !e.Enabled:
		e.Status = "Désactivé"
	default:
		e.Status = "Déconnecté"
	}
	return e
}

// networkID names a Wi-Fi network by its SSID bytes, which need not be text.
// unnamedNetwork is a network whose name shows nothing.
const unnamedNetwork = "Réseau sans nom"

func networkID(ssid []byte) string { return hex.EncodeToString(ssid) }

func readAccessPoints(conn *dbus.Conn, wifi nmDeviceInfo, byID map[string]dbus.ObjectPath, saved []savedConnection) []settings.Network {
	var paths []dbus.ObjectPath
	if conn.Object(nmName, wifi.path).Call(nmWireless+".GetAllAccessPoints", 0).Store(&paths) != nil {
		return []settings.Network{}
	}
	// The access point of the network joined may be missing from the last
	// list, just after the connection: it is still that network.
	if wifi.activeAP != "" && wifi.activeAP != "/" && !slices.Contains(paths, wifi.activeAP) {
		paths = append(paths, wifi.activeAP)
	}
	var activeSSID []byte
	networks := map[string]*settings.Network{}
	for _, p := range paths {
		ap, err := getAll(conn, nmName, p, nmAccessPoint)
		if err != nil {
			continue
		}
		ssid := value[[]byte](ap, "Ssid")
		if len(ssid) == 0 {
			continue // hidden network
		}
		id := networkID(ssid)
		if p == wifi.activeAP {
			activeSSID = ssid
		}
		signal := int(value[byte](ap, "Strength"))
		if n, ok := networks[id]; ok && n.Signal >= signal {
			continue
		}
		byID[id] = p
		networks[id] = &settings.Network{ID: id, Name: settings.DisplayName(string(ssid), unnamedNetwork), Signal: signal,
			Security: security(value[uint32](ap, "Flags"), value[uint32](ap, "WpaFlags"), value[uint32](ap, "RsnFlags")),
			Saved:    slices.ContainsFunc(saved, func(c savedConnection) bool { return bytes.Equal(c.ssid, ssid) })}
	}
	list := make([]settings.Network, 0, len(networks))
	for _, n := range networks {
		n.Active = activeSSID != nil && n.ID == networkID(activeSSID)
		list = append(list, *n)
	}
	return list
}

func security(flags, wpa, rsn uint32) string {
	var parts []string
	switch {
	case rsn&(key8021X|keyEAP3192) != 0 || wpa&key8021X != 0:
		return settings.SecurityEnterprise
	case rsn&keySAE != 0 && rsn&keyPSK != 0:
		parts = append(parts, "WPA2", "WPA3")
	case rsn&keySAE != 0:
		parts = append(parts, "WPA3")
	case rsn&keyPSK != 0:
		parts = append(parts, "WPA2")
	case wpa&keyPSK != 0:
		parts = append(parts, "WPA")
	case rsn&(keyOWE|keyOWETM) != 0:
		return "" // encrypted but open to everyone
	case flags&apPrivacy != 0:
		return "WEP"
	}
	return strings.Join(parts, " ")
}

// savedNetworks lists the saved Wi-Fi networks by name, one per SSID
// whatever its connections.
func savedNetworks(saved []savedConnection) []settings.SavedNetwork {
	byID := map[string]*settings.SavedNetwork{}
	for _, c := range saved {
		if len(c.ssid) == 0 {
			continue
		}
		id := networkID(c.ssid)
		if n, ok := byID[id]; ok {
			n.Secured = n.Secured || c.secured
			continue
		}
		byID[id] = &settings.SavedNetwork{ID: id, Name: settings.DisplayName(string(c.ssid), unnamedNetwork), Secured: c.secured}
	}
	list := make([]settings.SavedNetwork, 0, len(byID))
	for _, n := range byID {
		list = append(list, *n)
	}
	settings.SortSaved(list)
	return list
}

// forgetWiFi deletes the saved connections of a network, with their
// passwords; NetworkManager leaves the network if it is joined.
func forgetWiFi(conn *dbus.Conn, id string) error {
	found := false
	for _, c := range savedConnections(conn) {
		if networkID(c.ssid) != id {
			continue
		}
		found = true
		if err := conn.Object(nmName, c.path).Call(nmName+".Settings.Connection.Delete", 0).Err; err != nil {
			return nmError(err)
		}
	}
	if !found {
		return errors.New("Ce réseau n’est plus enregistré.")
	}
	return nil
}

// savedConnection is a saved Wi-Fi connection; secured when it keeps a
// password or a sign-in.
type savedConnection struct {
	path    dbus.ObjectPath
	ssid    []byte
	secured bool
}

func savedConnections(conn *dbus.Conn) []savedConnection {
	var paths []dbus.ObjectPath
	if conn.Object(nmName, nmSettings).Call(nmName+".Settings.ListConnections", 0).Store(&paths) != nil {
		return nil
	}
	var list []savedConnection
	for _, p := range paths {
		var s map[string]map[string]dbus.Variant
		if conn.Object(nmName, p).Call(nmName+".Settings.Connection.GetSettings", 0).Store(&s) != nil {
			continue
		}
		if wifi, ok := s["802-11-wireless"]; ok {
			_, secured := s["802-11-wireless-security"]
			list = append(list, savedConnection{path: p, ssid: value[[]byte](wifi, "ssid"), secured: secured})
		}
	}
	return list
}

func primaryName(conn *dbus.Conn, active dbus.ObjectPath) string {
	if active == "" || active == "/" {
		return ""
	}
	a, err := getAll(conn, nmName, active, nmActive)
	if err != nil {
		return ""
	}
	return value[string](a, "Id")
}

// wifiTarget is a network to join: its access point and SSID.
type wifiTarget struct {
	settings.Network
	ap   dbus.ObjectPath
	ssid []byte
}

func findWiFi(n network, id string) (wifiTarget, error) {
	ap, ok := n.accessPoints[id]
	if !ok || n.wifiDevice == "" {
		return wifiTarget{}, errors.New("Réseau introuvable. Actualisez la liste.")
	}
	t := wifiTarget{ap: ap}
	for _, w := range n.Networks {
		if w.ID == id {
			t.Network = w
		}
	}
	ssid, err := hex.DecodeString(id)
	if err != nil {
		return wifiTarget{}, errors.New("Ce réseau n’est plus disponible. Actualisez la liste.")
	}
	t.ssid = ssid
	return t, nil
}

// newConnection is the settings of a new Wi-Fi connection, before its
// security.
func (t wifiTarget) newConnection() map[string]map[string]dbus.Variant {
	return map[string]map[string]dbus.Variant{
		"connection":      {"type": dbus.MakeVariant("802-11-wireless"), "id": dbus.MakeVariant(t.Name)},
		"802-11-wireless": {"ssid": dbus.MakeVariant(t.ssid), "mode": dbus.MakeVariant("infrastructure")},
	}
}

// connectWiFi joins a network: a saved one without a password, another one
// with the password typed by the user.
func connectWiFi(conn *dbus.Conn, n network, id, password string) error {
	target, err := findWiFi(n, id)
	if err != nil {
		return err
	}
	nm := conn.Object(nmName, nmPath)
	saved, found := target.saved(conn)
	switch {
	case found && password == "":
		return nmError(nm.Call(nmName+".ActivateConnection", 0, saved, n.wifiDevice, target.ap).Err)
	case found && target.Security != "" && target.Security != settings.SecurityEnterprise:
		// A new password for a saved network, whose password changed.
		return updateAndActivate(conn, saved, n.wifiDevice, target.ap, settingPSK, map[string]dbus.Variant{"psk": dbus.MakeVariant(password), "psk-flags": dbus.MakeVariant(uint32(0))})
	}
	connection := target.newConnection()
	switch target.Security {
	case "":
	case settings.SecurityEnterprise:
		return errors.New(needsLogin)
	case "WEP":
		return errors.New("Les réseaux WEP ne sont pas sûrs et ne sont pas pris en charge.")
	default:
		if password == "" {
			return errors.New("Saisissez le mot de passe du réseau.")
		}
		keyMgmt := "wpa-psk"
		if target.Security == "WPA3" {
			keyMgmt = "sae"
		}
		connection["802-11-wireless-security"] = map[string]dbus.Variant{"key-mgmt": dbus.MakeVariant(keyMgmt), "psk": dbus.MakeVariant(password)}
	}
	return nmError(nm.Call(nmName+".AddAndActivateConnection", 0, connection, n.wifiDevice, target.ap).Err)
}

// Inner authentication of each enterprise method.
var phase2 = map[string]string{settings.MethodPEAP: "mschapv2", settings.MethodTTLS: "pap"}

// connectEnterprise joins an enterprise network with WPA-EAP. The server
// certificate must chain to a system authority and name the domain typed
// by the user: without this check, a fake access point would receive the
// password.
func connectEnterprise(conn *dbus.Conn, n network, id string, login settings.EnterpriseLogin) error {
	if err := login.Check(); err != nil {
		return err
	}
	target, err := findWiFi(n, id)
	if err != nil {
		return err
	}
	if target.Security != settings.SecurityEnterprise {
		return errors.New("Ce réseau n’est pas un réseau d’entreprise.")
	}
	eap := map[string]dbus.Variant{
		"eap":                 dbus.MakeVariant([]string{login.Method}),
		"phase2-auth":         dbus.MakeVariant(phase2[login.Method]),
		"identity":            dbus.MakeVariant(strings.TrimSpace(login.Identity)),
		"password":            dbus.MakeVariant(login.Password),
		"system-ca-certs":     dbus.MakeVariant(true),
		"domain-suffix-match": dbus.MakeVariant(login.Domain),
		// NetworkManager keeps the password, as for personal networks.
		"password-flags": dbus.MakeVariant(uint32(0)),
	}
	// A saved network keeps its connection, with the new sign-in.
	if saved, found := target.saved(conn); found {
		return updateAndActivate(conn, saved, n.wifiDevice, target.ap, settingEAP, eap)
	}
	connection := target.newConnection()
	connection[settingPSK] = map[string]dbus.Variant{"key-mgmt": dbus.MakeVariant("wpa-eap")}
	connection[settingEAP] = eap
	return nmError(conn.Object(nmName, nmPath).Call(nmName+".AddAndActivateConnection", 0, connection, n.wifiDevice, target.ap).Err)
}

// saved returns the saved connection of the network, if any.
func (t wifiTarget) saved(conn *dbus.Conn) (dbus.ObjectPath, bool) {
	for _, c := range savedConnections(conn) {
		if bytes.Equal(c.ssid, t.ssid) {
			return c.path, true
		}
	}
	return "", false
}

// updateAndActivate changes values of one setting of a saved connection,
// then activates it.
func updateAndActivate(conn *dbus.Conn, path, device, ap dbus.ObjectPath, setting string, values map[string]dbus.Variant) error {
	saved := conn.Object(nmName, path)
	var s map[string]map[string]dbus.Variant
	if err := saved.Call(nmName+".Settings.Connection.GetSettings", 0).Store(&s); err != nil {
		return nmError(err)
	}
	// The former address and route lists come back next to their
	// replacements, and NetworkManager refuses both together.
	for _, ip := range []string{"ipv4", "ipv6"} {
		delete(s[ip], "addresses")
		delete(s[ip], "routes")
	}
	if s[setting] == nil {
		s[setting] = map[string]dbus.Variant{}
	}
	for k, v := range values {
		s[setting][k] = v
	}
	if err := saved.Call(nmName+".Settings.Connection.Update", 0, s).Err; err != nil {
		return nmError(err)
	}
	return nmError(conn.Object(nmName, nmPath).Call(nmName+".ActivateConnection", 0, path, device, ap).Err)
}

func setEthernet(conn *dbus.Conn, path dbus.ObjectPath, enabled bool) error {
	if enabled {
		if err := setProp(conn, nmName, path, nmDevice, "Autoconnect", true); err != nil {
			return nmError(err)
		}
		return nmError(conn.Object(nmName, nmPath).Call(nmName+".ActivateConnection", 0, dbus.ObjectPath("/"), path, dbus.ObjectPath("/")).Err)
	}
	// Off is « no longer joins by itself », as in the network VM
	// (osixia-atoll-netvm-agent setEthernet): a cable unplugged or not connected has
	// nothing to disconnect, which NetworkManager refuses as NotActive.
	if err := setProp(conn, nmName, path, nmDevice, "Autoconnect", false); err != nil {
		return nmError(err)
	}
	err := conn.Object(nmName, path).Call(nmDevice+".Disconnect", 0).Err
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) && strings.HasSuffix(dbusErr.Name, ".NotActive") {
		return nil
	}
	return nmError(err)
}

// nmError turns a NetworkManager refusal into a message for the user.
func nmError(err error) error {
	if err == nil {
		return nil
	}
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) && strings.Contains(dbusErr.Name, "PermissionDenied") {
		return errors.New("Ce changement n’est pas autorisé sur cet ordinateur.")
	}
	log.Printf("network: %v", err)
	return errors.New("Le réseau n’a pas accepté ce changement. Réessayez ; si cela recommence, redémarrez l’ordinateur.")
}
