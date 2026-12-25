package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/p11relay"
	"github.com/osixia/atoll/agent/internal/wifisec"
)

// wpa_supplicant over the bus of the VM.
const wpaName = "fi.w1.wpa_supplicant1"

// NetworkManager over the bus of the VM.
const (
	nmName        = "org.freedesktop.NetworkManager"
	nmPath        = "/org/freedesktop/NetworkManager"
	nmDevice      = nmName + ".Device"
	nmWired       = nmName + ".Device.Wired"
	nmWireless    = nmName + ".Device.Wireless"
	nmAccessPoint = nmName + ".AccessPoint"
	nmActive      = nmName + ".Connection.Active"
	nmIP4         = nmName + ".IP4Config"
	nmIP6         = nmName + ".IP6Config"
	nmDHCP4       = nmName + ".DHCP4Config"
	nmSettings    = nmName + ".Settings"
	nmConnection  = nmName + ".Settings.Connection"
	settingsPath  = "/org/freedesktop/NetworkManager/Settings"
)

// Device types and states, reasons, states of an active connection.
const (
	deviceEthernet = 1
	deviceWiFi     = 2

	deviceDisconnected = 30
	deviceActivated    = 100
	deviceDeactivating = 110
	deviceFailed       = 120

	reasonNoSecrets         = 7
	reasonSupplicantGone    = 8
	reasonSupplicantTimeout = 11
	reasonSSIDNotFound      = 53
	// IP configuration unavailable: no address from the network.
	reasonNoAddress       = 5
	activeActivating      = 1
	activeActivated       = 2
	activeDeactivating    = 3
	addConnectionInMemory = 0x2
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
	pairTKIP   = 0x4
	pairCCMP   = 0x8
	groupTKIP  = 0x40
)

// Inner authentication of each enterprise method.
var phase2 = map[netvmv1.EnterpriseMethod][2]string{
	netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP: {"peap", "mschapv2"},
	netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS: {"ttls", "pap"},
}

// authorities are the certificate authorities of the image, which check
// the authentication server of an enterprise network.
// A search shows as in progress until the card lists the networks again,
// or at the latest for scanFor.
const scanFor = 15 * time.Second

const authorities = "/etc/ssl/certs/ca-certificates.crt"

// serverAuthority is what the certificate of the server of e must chain to:
// its private authority alone, in DER, which NetworkManager takes as such,
// or without one the authorities of the image. Never nothing, which would
// not check the server.
func serverAuthority(e *netvmv1.Enterprise) dbus.Variant {
	if len(e.Authority) != 0 {
		return dbus.MakeVariant(e.Authority)
	}
	return dbus.MakeVariant(append([]byte("file://"+authorities), 0))
}

// signIn is the 802.1X part of the connection id, Wi-Fi or cable. The
// certificate of the server must chain to its authority (serverAuthority)
// and name the domain: a fake access point, or the switch of another network,
// never receives the password, nor the sign-in of the computer by its
// certificate.
func signIn(id string, e *netvmv1.Enterprise) map[string]dbus.Variant {
	s := map[string]dbus.Variant{
		"identity":            dbus.MakeVariant(strings.TrimSpace(e.Identity)),
		"ca-cert":             serverAuthority(e),
		"domain-suffix-match": dbus.MakeVariant(e.Domain),
	}
	if e.Method == netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS {
		// The certificate, and the address of its key, held elsewhere
		// (sign.go).
		s["eap"] = dbus.MakeVariant([]string{"tls"})
		s["client-cert"] = dbus.MakeVariant(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.Certificate}))
		s["private-key"] = dbus.MakeVariant(p11relay.PEM(id))
		s["private-key-password-flags"] = dbus.MakeVariant(notRequired)
		return s
	}
	methods := phase2[e.Method]
	s["eap"] = dbus.MakeVariant([]string{methods[0]})
	s["phase2-auth"] = dbus.MakeVariant(methods[1])
	s["password-flags"] = dbus.MakeVariant(agentOwned)
	return s
}

// notRequired is a secret there is none of (NM_SETTING_SECRET_FLAG_NOT_REQUIRED).
const notRequired = uint32(0x4)

// agentOwned marks a secret its agent gives (NM_SETTING_SECRET_FLAG_AGENT_OWNED).
const agentOwned = uint32(0x1)

// portalConfig is where the captive portal test of the policy goes.
const portalConfig = "/etc/NetworkManager/conf.d/portal.conf"

// manager drives NetworkManager as the configuration of osixia-atoll-agent says.
type manager struct {
	conn *dbus.Conn
	// nat64 translates toward the NAT64 of a network that offers only IPv6.
	nat64   translator
	pref64  *pref64Cache
	primary dbus.ObjectPath

	mu sync.Mutex
	// config is the latest configuration applied; given, the connections
	// as given, to tell those that changed.
	config *netvmv1.Config
	given  map[string]*netvmv1.Connection
	// givenWired are the connections of the Ethernet cards as given, by
	// identifier (wiredID); wiredRefused, the cards whose account the network
	// refused, by MAC address; eapol, the 802.1X requests of the cards.
	givenWired   map[string]*netvmv1.Wired
	wiredRefused map[string]bool
	eapol        eapolWatch
	// refused are the connections whose secrets the network refused since
	// they were given; trying the connection a Wi-Fi activation is for.
	refused map[string]bool
	trying  string
	// left is why the card last left a network, since it last tried one.
	left atomic.Int32
	// scanning since a search was asked, or the Wi-Fi turned on, until the
	// list changes, or at the latest at scanUntil.
	scanning  bool
	lastScan  int64
	scanUntil time.Time
	// wpa3 are the networks in range that offer WPA3 (SAE), by name, from
	// the latest list; keyMgmt, how NetworkManager signs in to each
	// personal network.
	wpa3    map[string]bool
	keyMgmt map[string]string
	// joined is how the Wi-Fi in use was signed in to, read once by join.
	joined struct {
		active dbus.ObjectPath
		id     string
		wpa3   bool
	}
	// seen are the networks found lately, by name.
	seen map[string]seenNetwork
	// agent is the secret agent of NetworkManager; secrets, the secrets
	// osixia-atoll-agent gave, by connection, while it is given the same
	// (secrets.go).
	agent *secretAgent
	// signs has osixia-atoll-agent sign for the connections by certificate.
	signs   *signer
	secrets map[string]*netvmv1.Secret
}

func newManager(conn *dbus.Conn) *manager {
	m := &manager{conn: conn, given: map[string]*netvmv1.Connection{}, refused: map[string]bool{}, givenWired: map[string]*netvmv1.Wired{}, wiredRefused: map[string]bool{},
		wpa3: map[string]bool{}, keyMgmt: map[string]string{}, secrets: map[string]*netvmv1.Secret{}, signs: &signer{}}
	m.agent = &secretAgent{m: m}
	return m
}

// The sign-ins of a personal network: WPA3 (SAE) as soon as the network
// offers it, alone or beside WPA2, whose password can be tried offline
// from a recorded exchange; WPA2 otherwise, never once joined by WPA3: a
// fake access point of the same name, offering WPA2 only, would make the
// card send what can be tried offline.
const (
	keyMgmtWPA2 = "wpa-psk"
	keyMgmtWPA3 = "sae"
)

// method is how to sign in to the personal network n, as the latest list
// shows it. The caller holds m.mu.
func (m *manager) method(n *netvmv1.Connection) string {
	if n.Wpa3 || m.joined.wpa3 && m.joined.id == n.Id || m.wpa3[string(n.Ssid)] {
		return keyMgmtWPA3
	}
	return keyMgmtWPA2
}

// fit signs in to each personal network in range as it offers: a network
// that moved to WPA3, or one first met out of range, changes method, and
// back while never joined by WPA3, which anyone may have offered; the
// connection in use keeps its own until it joins again. The caller holds
// m.mu.
func (m *manager) fit() {
	var paths map[string]dbus.ObjectPath
	loaded := false
	for id, n := range m.given {
		_, inRange := m.wpa3[string(n.Ssid)]
		if n.Security != netvmv1.Security_SECURITY_PERSONAL || !inRange || m.keyMgmt[id] == m.method(n) {
			continue
		}
		// Most status reports need no migration at all. Read saved connection
		// objects only when a change is actually needed, once for this pass.
		if !loaded {
			paths, loaded = m.wifiConnections(), true
		}
		path, ok := paths[id]
		if !ok {
			continue
		}
		method := m.method(n)
		if err := m.conn.Object(nmName, path).Call(nmConnection+".Update", 0, settings(n, method, m.weakForbidden(), m.hostname())).Err; err != nil {
			log.Printf("connection %s: %s: %v", id, method, err)
			continue
		}
		m.keyMgmt[id] = method
	}
}

// apply makes NetworkManager hold the connections of c, and nothing else of
// Wi-Fi.
func (m *manager) apply(c *netvmv1.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	nm := m.conn.Object(nmName, nmPath)
	if err := nm.SetProperty(nmName+".WirelessEnabled", dbus.MakeVariant(c.WifiEnabled)); err != nil {
		return fmt.Errorf("Wi-Fi: %w", err)
	}
	// Turned on, the card searches by itself once ready, too early for a
	// search asked meanwhile: that one shows as in progress.
	if wifi := m.devices(deviceWiFi); c.WifiEnabled && (m.config == nil || !m.config.WifiEnabled) && len(wifi) > 0 {
		m.scanning, m.lastScan, m.scanUntil = true, wifi[0].lastScan, time.Now().Add(scanFor)
	}
	m.signs.follow(c)
	want := map[string]*netvmv1.Connection{}
	for _, n := range c.Connections {
		want[n.Id] = n
	}
	// Those gone or changed leave, the network they join with them.
	for id, path := range m.wifiConnections() {
		if n, ok := want[id]; ok && proto.Equal(n, m.given[id]) && c.WeakForbidden == m.weakForbidden() && c.DhcpHostname == m.hostname() {
			continue
		}
		// WPA3 learned of the network in use: it stays joined.
		if n, ok := want[id]; ok && sameButWPA3(n, m.given[id]) && m.keyMgmt[id] == m.method(n) && c.WeakForbidden == m.weakForbidden() && c.DhcpHostname == m.hostname() {
			m.given[id] = proto.Clone(n).(*netvmv1.Connection)
			continue
		}
		if err := m.conn.Object(nmName, path).Call(nmConnection+".Delete", 0).Err; err != nil {
			return fmt.Errorf("connection %s: %w", id, err)
		}
		if m.joined.id == id {
			m.forgetJoined()
		}
		delete(m.given, id)
		delete(m.refused, id)
		delete(m.keyMgmt, id)
		delete(m.secrets, id)
	}
	for id, n := range want {
		if _, ok := m.given[id]; ok {
			continue
		}
		method := m.method(n)
		var path dbus.ObjectPath
		var result map[string]dbus.Variant
		err := m.conn.Object(nmName, settingsPath).Call(nmSettings+".AddConnection2", 0, settings(n, method, c.WeakForbidden, c.DhcpHostname), uint32(addConnectionInMemory), map[string]dbus.Variant{}).Store(&path, &result)
		if err != nil {
			return fmt.Errorf("connection %s: %w", id, err)
		}
		m.given[id] = proto.Clone(n).(*netvmv1.Connection)
		if n.Security == netvmv1.Security_SECURITY_PERSONAL {
			m.keyMgmt[id] = method
		}
	}
	changed, err := m.applyWired(c)
	if err != nil {
		return fmt.Errorf("Ethernet: %w", err)
	}
	for _, d := range m.devices(deviceEthernet) {
		disabled := false
		for _, mac := range c.EthernetDisabled {
			disabled = disabled || mac == d.mac
		}
		// Its settings changed: it joins again with them.
		if changed[d.mac] && !disabled && d.autoconnect {
			if d.carrier {
				m.joinWired(d)
			}
			continue
		}
		if err := m.setEthernet(d, !disabled); err != nil {
			return fmt.Errorf("Ethernet %s: %w", d.mac, err)
		}
	}
	if err := m.setPortal(c); err != nil {
		return fmt.Errorf("portal: %w", err)
	}
	if m.config == nil || c.DhcpHostname != m.hostname() {
		if err := writeHostname(c.DhcpHostname); err != nil {
			return fmt.Errorf("host name: %w", err)
		}
	}
	m.config = c
	return nil
}

// sameButWPA3 tells whether the personal networks a and b differ by
// Connection.wpa3 at most.
func sameButWPA3(a, b *netvmv1.Connection) bool {
	if a == nil || b == nil || a.Security != netvmv1.Security_SECURITY_PERSONAL {
		return false
	}
	c := proto.Clone(a).(*netvmv1.Connection)
	c.Wpa3 = b.Wpa3
	return proto.Equal(c, b)
}

// settings are those of a NetworkManager connection named by its
// identifier: it joins by itself when in range, a personal network by
// keyMgmt, with CCMP only when strict: never WPA nor TKIP. Its secret is
// its agent's, asked when it joins (secrets.go).
func settings(n *netvmv1.Connection, keyMgmt string, strict bool, hostname string) map[string]map[string]dbus.Variant {
	s := map[string]map[string]dbus.Variant{
		"connection":      {"type": dbus.MakeVariant("802-11-wireless"), "id": dbus.MakeVariant(n.Id), "autoconnect": dbus.MakeVariant(true)},
		"802-11-wireless": {"ssid": dbus.MakeVariant(n.Ssid), "mode": dbus.MakeVariant("infrastructure"), "hidden": dbus.MakeVariant(n.Hidden)},
		"ipv4":            dhcpIPv4(hostname),
		"ipv6":            autoIPv6(hostname),
	}
	if n.Address != nil {
		s["ipv4"] = staticIPv4(n.Address)
	} else {
		// No address within this time, the join fails with its reason
		// before joinTime, and the interface asks for a fixed one.
		s["ipv4"]["dhcp-timeout"] = dbus.MakeVariant(int32(wifiDHCPTime / time.Second))
	}
	switch n.Security {
	case netvmv1.Security_SECURITY_PERSONAL:
		s["802-11-wireless-security"] = map[string]dbus.Variant{"key-mgmt": dbus.MakeVariant(keyMgmt), "psk-flags": dbus.MakeVariant(agentOwned)}
		if strict {
			for k, v := range map[string][]string{"proto": {"rsn"}, "pairwise": {"ccmp"}, "group": {"ccmp"}} {
				s["802-11-wireless-security"][k] = dbus.MakeVariant(v)
			}
		}
	case netvmv1.Security_SECURITY_ENTERPRISE:
		s["802-11-wireless-security"] = map[string]dbus.Variant{"key-mgmt": dbus.MakeVariant("wpa-eap")}
		s["802-1x"] = signIn(n.Id, n.Enterprise)
	}
	return s
}

// wifiConnections are the Wi-Fi connections of NetworkManager by
// identifier.
func (m *manager) wifiConnections() map[string]dbus.ObjectPath {
	var paths []dbus.ObjectPath
	if m.conn.Object(nmName, settingsPath).Call(nmSettings+".ListConnections", 0).Store(&paths) != nil {
		return nil
	}
	list := map[string]dbus.ObjectPath{}
	for _, p := range paths {
		var s map[string]map[string]dbus.Variant
		if m.conn.Object(nmName, p).Call(nmConnection+".GetSettings", 0).Store(&s) != nil {
			continue
		}
		if value[string](s["connection"], "type") == "802-11-wireless" {
			list[value[string](s["connection"], "id")] = p
		}
	}
	return list
}

// device is a card NetworkManager manages.
type device struct {
	// usb: on USB, through the USB VM.
	usb bool
	// iface is the name of its interface in the VM.
	iface  string
	path   dbus.ObjectPath
	kind   uint32
	mac    string
	state  uint32
	reason uint32
	active dbus.ObjectPath
	// autoconnect, carrier for Ethernet; for Wi-Fi, the access point in
	// use and when it last found the networks.
	autoconnect bool
	carrier     bool
	ap          dbus.ObjectPath
	lastScan    int64
}

func (m *manager) devices(kinds ...uint32) []device {
	var paths []dbus.ObjectPath
	if m.conn.Object(nmName, nmPath).Call(nmName+".GetDevices", 0).Store(&paths) != nil {
		return nil
	}
	var list []device
	for _, p := range paths {
		props, err := getAll(m.conn, p, nmDevice)
		kind := value[uint32](props, "DeviceType")
		if err != nil || !slices.Contains(kinds, kind) || !value[bool](props, "Managed") || !value[bool](props, "Real") {
			continue
		}
		d := device{path: p, kind: kind, mac: strings.ToLower(value[string](props, "HwAddress")), state: value[uint32](props, "State"),
			autoconnect: value[bool](props, "Autoconnect")}
		if r, ok := props["StateReason"].Value().([]any); ok && len(r) == 2 {
			d.reason, _ = r[1].(uint32)
		}
		if a := value[dbus.ObjectPath](props, "ActiveConnection"); a != "/" {
			d.active = a
		}
		switch kind {
		case deviceEthernet:
			d.iface = value[string](props, "Interface")
			if target, err := filepath.EvalSymlinks("/sys/class/net/" + value[string](props, "Interface")); err == nil {
				d.usb = strings.Contains(target, "/usb")
			}
			if w, err := getAll(m.conn, p, nmWired); err == nil {
				d.carrier = value[bool](w, "Carrier")
			}
		case deviceWiFi:
			if w, err := getAll(m.conn, p, nmWireless); err == nil {
				d.ap, d.lastScan = value[dbus.ObjectPath](w, "ActiveAccessPoint"), value[int64](w, "LastScan")
			}
		}
		list = append(list, d)
	}
	return list
}

// setEthernet lets a card connect by itself, or disconnects it and keeps
// it so.
func (m *manager) setEthernet(d device, enabled bool) error {
	if d.autoconnect == enabled {
		if !enabled || !d.carrier || d.state > deviceDisconnected && d.state <= deviceActivated {
			return nil
		}
	} else {
		if err := m.conn.Object(nmName, d.path).SetProperty(nmDevice+".Autoconnect", dbus.MakeVariant(enabled)); err != nil {
			return err
		}
	}
	if enabled {
		// Joining is only a try: the card says in the status how it went.
		// A refusal, such as no connection NetworkManager can use on it,
		// must not leave the configuration unapplied, which osixia-atoll-agent
		// would take for a VM still starting.
		if err := m.conn.Object(nmName, nmPath).Call(nmName+".ActivateConnection", 0, dbus.ObjectPath("/"), d.path, dbus.ObjectPath("/")).Err; err != nil {
			log.Printf("Ethernet %s: %v", d.mac, err)
		}
		return nil
	}
	if d.state > deviceDisconnected && d.state < deviceDeactivating {
		return m.conn.Object(nmName, d.path).Call(nmDevice+".Disconnect", 0).Err
	}
	return nil
}

// setPortal gives NetworkManager the captive portal test of the policy,
// none without one.
func (m *manager) setPortal(c *netvmv1.Config) error {
	if m.config != nil && m.config.PortalUrl == c.PortalUrl && m.config.PortalAnswer == c.PortalAnswer {
		return nil
	}
	content := "[connectivity]\nenabled=false\n"
	if c.PortalUrl != "" {
		content = fmt.Sprintf("[connectivity]\nenabled=true\nuri=%s\nresponse=%s\ninterval=300\n", c.PortalUrl, strings.TrimSpace(c.PortalAnswer))
	}
	if err := write(portalConfig, content); err != nil {
		return err
	}
	// Reload the configuration files only.
	return m.conn.Object(nmName, nmPath).Call(nmName+".Reload", 0, uint32(0x1)).Err
}

// logDisconnects tells on the console why the Wi-Fi leaves a network, which
// NetworkManager does not say: the code of the access point (802.11),
// negative when the card itself left. Only that number.
func logDisconnects(m *manager) {
	conn, err := dbus.Connect("unix:path=" + busSocket)
	if err != nil {
		log.Printf("disconnections: %v", err)
		return
	}
	signals := make(chan *dbus.Signal, 16)
	conn.Signal(signals)
	if err := conn.AddMatchSignal(dbus.WithMatchSender(wpaName), dbus.WithMatchInterface("org.freedesktop.DBus.Properties"), dbus.WithMatchMember("PropertiesChanged")); err != nil {
		log.Printf("disconnections: %v", err)
		return
	}
	for s := range signals {
		if reason, ok := disconnectReason(s); ok && reason != 0 {
			log.Printf("wifi: left the network, reason %d", reason)
			m.left.Store(reason)
		}
		if joined(s) {
			go m.logAccessPoint()
		}
	}
}

// joined tells a change of wpa_supplicant to a network it just joined.
func joined(s *dbus.Signal) bool {
	if len(s.Body) < 2 || s.Body[0] != wpaName+".Interface" {
		return false
	}
	changed, ok := s.Body[1].(map[string]dbus.Variant)
	return ok && value[string](changed, "State") == "completed"
}

// logAccessPoint tells on the console the band and the signal of the access
// point just joined, once NetworkManager knows it.
func (m *manager) logAccessPoint() {
	time.Sleep(300 * time.Millisecond)
	for _, d := range m.devices(deviceWiFi) {
		if d.ap == "" || d.ap == "/" {
			continue
		}
		if ap, err := getAll(m.conn, d.ap, nmAccessPoint); err == nil {
			log.Printf("wifi: joined at %d MHz, signal %d %%", value[uint32](ap, "Frequency"), value[byte](ap, "Strength"))
		}
	}
}

// logKernel copies on the console what the kernel says of the Wi-Fi, which
// the quiet start of the VM keeps from it: why a card loses its access point,
// the rules of its country. Addresses of the card and of the access point
// included, on a console only root reads.
func logKernel() {
	f, err := os.Open("/dev/kmsg")
	if err != nil {
		log.Printf("kernel messages: %v", err)
		return
	}
	defer f.Close()
	record := make([]byte, 8192)
	for {
		n, err := f.Read(record)
		if errors.Is(err, syscall.EPIPE) {
			// Overwritten before being read: on with the next one.
			continue
		}
		if err != nil {
			log.Printf("kernel messages: %v", err)
			return
		}
		if line, ok := wifiKernelLine(string(record[:n])); ok {
			log.Printf("kernel: %s", line)
		}
	}
}

// wifiKernelLine is the message of a record of /dev/kmsg, "level,number,time,
// flags;message" and lines of context, when it is about the Wi-Fi.
func wifiKernelLine(record string) (string, bool) {
	_, message, ok := strings.Cut(record, ";")
	if !ok {
		return "", false
	}
	message, _, _ = strings.Cut(message, "\n")
	for _, about := range []string{"wlan", "iwlwifi", "cfg80211", "ieee80211"} {
		if strings.Contains(message, about) {
			return message, true
		}
	}
	return "", false
}

// disconnectReason reads the reason in a change of properties of
// wpa_supplicant.
func disconnectReason(s *dbus.Signal) (int32, bool) {
	if len(s.Body) < 2 || s.Body[0] != wpaName+".Interface" {
		return 0, false
	}
	changed, ok := s.Body[1].(map[string]dbus.Variant)
	if !ok {
		return 0, false
	}
	reason, ok := changed["DisconnectReason"].Value().(int32)
	return reason, ok
}

// status reads the state of the cards and of the connection.
func (m *manager) status() *netvmv1.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := &netvmv1.Status{Wifi: &netvmv1.Wifi{}}
	if m.config != nil {
		s.Generation = m.config.Generation
	}
	// Share repeated properties only within this report. In particular a
	// failed connection read is never replaced by an older successful one.
	read := reportProperties(m.conn)
	nm, err := read(nmPath, nmName)
	if err != nil {
		m.noUplink()
		return s
	}
	var wifi, ethernet []device
	for _, d := range m.devices(deviceWiFi, deviceEthernet) {
		if d.kind == deviceWiFi {
			wifi = append(wifi, d)
		} else {
			ethernet = append(ethernet, d)
		}
	}
	s.Wifi.Present = len(wifi) > 0
	hardware := value[bool](nm, "WirelessHardwareEnabled")
	s.Wifi.Enabled, s.Wifi.HardwareEnabled = value[bool](nm, "WirelessEnabled") && hardware, hardware
	if len(wifi) > 0 {
		w := wifi[0]
		m.track(w, read)
		if m.scanning && (w.lastScan != m.lastScan || time.Now().After(m.scanUntil)) {
			m.scanning = false
		}
		s.Wifi.Scanning = m.scanning
		if w.active != "" {
			s.Active = m.active(w.active, "", read)
		}
		// Before the networks are fitted: joined by WPA3, never back.
		m.followJoined(w, s.Active)
		if s.Wifi.Enabled {
			s.Wifi.Networks = m.networks(w)
			m.fit()
		}
	}
	ifaces := map[string]string{}
	now := time.Now()
	for _, d := range ethernet {
		ifaces[d.iface] = d.mac
		s.Ethernet = append(s.Ethernet, &netvmv1.Ethernet{Mac: d.mac, Carrier: d.carrier, Enabled: d.autoconnect,
			Connected: d.state == deviceActivated, Usb: d.usb, Eapol: d.carrier && m.eapol.asked(d.mac, now), Refused: m.accountRefused(d)})
		if s.Active == nil && d.active != "" {
			s.Active = m.active(d.active, d.mac, read)
		}
	}
	m.eapol.follow(ifaces)
	for id := range m.refused {
		s.Refused = append(s.Refused, id)
	}
	if primary := value[dbus.ObjectPath](nm, "PrimaryConnection"); primary != "/" && primary != "" {
		s.Uplink = m.uplink(primary, read)
		// NetworkManager can report full connectivity over IPv6 alone.
		// Keep the sign-in page ahead of a translation diagnosis.
		if m.nat64.unavailable() && value[uint32](nm, "Connectivity") != 2 {
			s.Connectivity = netvmv1.Connectivity_CONNECTIVITY_IPV6_ONLY
			return s
		}
	} else {
		m.noUplink()
	}
	switch value[uint32](nm, "Connectivity") {
	case 1:
		s.Connectivity = netvmv1.Connectivity_CONNECTIVITY_NONE
	case 2:
		s.Connectivity = netvmv1.Connectivity_CONNECTIVITY_PORTAL
	case 3:
		s.Connectivity = netvmv1.Connectivity_CONNECTIVITY_LIMITED
	case 4:
		s.Connectivity = netvmv1.Connectivity_CONNECTIVITY_FULL
	}
	return s
}

// passwordRefused tells whether a failure comes from the password. NetworkManager
// ends any sign-in that lasts too long in "no secrets", even one the network
// accepted: the reason the card left says more. It does not leave at all when
// WPA3 refuses a password, in the very first exchange; a 802.11 code tells the
// others, negative when the card left by itself: 2, 14, 15, 16 and 23 are those
// of a handshake that does not end.
func passwordRefused(reason uint32, left int32) bool {
	if reason != reasonNoSecrets && reason != reasonSupplicantGone {
		return false
	}
	if left < 0 {
		left = -left
	}
	return slices.Contains([]int32{0, 2, 14, 15, 16, 23}, left)
}

// track notes the connection the Wi-Fi card tries, and marks it refused
// when the network refuses its secrets. The caller holds m.mu.
func (m *manager) track(w device, read propertyReader) {
	if w.active != "" {
		if a, err := read(w.active, nmActive); err == nil {
			if id := value[string](a, "Id"); m.given[id] != nil {
				m.trying = id
			}
		}
		return
	}
	if m.trying != "" && passwordRefused(w.reason, m.left.Load()) {
		m.refused[m.trying] = true
	}
	if m.trying != "" {
		m.left.Store(0)
	}
	m.trying = ""
}

// networks lists the networks in range, one per name, the strongest, and
// notes those that offer WPA3. The caller holds m.mu.
func (m *manager) networks(w device) []*netvmv1.Network {
	var paths []dbus.ObjectPath
	if m.conn.Object(nmName, w.path).Call(nmWireless+".GetAllAccessPoints", 0).Store(&paths) != nil {
		return nil
	}
	wpa3, weakOf := map[string]bool{}, map[string]bool{}
	defer func() { m.wpa3 = wpa3 }()
	byName := map[string]*netvmv1.Network{}
	var list []*netvmv1.Network
	for _, p := range paths {
		ap, err := getAll(m.conn, p, nmAccessPoint)
		if err != nil {
			continue
		}
		ssid := value[[]byte](ap, "Ssid")
		if len(ssid) == 0 || len(ssid) > 32 {
			continue // hidden network
		}
		signal := uint32(min(value[byte](ap, "Strength"), 100))
		// Every access point of the network must offer WPA3, or the card
		// could fail on one that does not.
		sae := value[uint32](ap, "RsnFlags")&keySAE != 0
		// One access point of weak security makes the network weak: the
		// card may join that one.
		weakOf[string(ssid)] = weakOf[string(ssid)] || weak(value[uint32](ap, "WpaFlags"), value[uint32](ap, "RsnFlags"))
		if offers, seen := wpa3[string(ssid)]; seen {
			wpa3[string(ssid)] = offers && sae
		} else {
			wpa3[string(ssid)] = sae
		}
		if n, ok := byName[string(ssid)]; ok {
			n.Signal = max(n.Signal, signal)
			continue
		}
		n := &netvmv1.Network{Ssid: bytes.Clone(ssid), Signal: signal,
			Security: security(value[uint32](ap, "Flags"), value[uint32](ap, "WpaFlags"), value[uint32](ap, "RsnFlags"))}
		byName[string(ssid)] = n
		list = append(list, n)
		if len(list) == 256 {
			break
		}
	}
	for _, n := range list {
		n.Wpa3 = n.Security == netvmv1.Security_SECURITY_PERSONAL && wpa3[string(n.Ssid)]
		n.Weak = n.Security == netvmv1.Security_SECURITY_PERSONAL && weakOf[string(n.Ssid)]
	}
	return m.remember(list, wpa3)
}

// keepNetworks is how long a network stays listed once out of the latest
// search: wpa_supplicant empties its list each time NetworkManager changes
// the address of the card, after a failed connection or to search, and the
// networks would vanish meanwhile.
const keepNetworks = 60 * time.Second

// remember adds to the networks found those found within keepNetworks, as
// last seen. The caller holds m.mu.
func (m *manager) remember(found []*netvmv1.Network, wpa3 map[string]bool) []*netvmv1.Network {
	now := time.Now()
	if m.seen == nil {
		m.seen = map[string]seenNetwork{}
	}
	for _, n := range found {
		m.seen[string(n.Ssid)] = seenNetwork{n, now}
	}
	list := found
	for ssid, s := range m.seen {
		switch {
		case now.Sub(s.at) > keepNetworks:
			delete(m.seen, ssid)
		case s.at != now && len(list) < 256:
			list = append(list, s.network)
			wpa3[ssid] = s.network.Wpa3
		}
	}
	return list
}

// seenNetwork is a network as last found.
type seenNetwork struct {
	network *netvmv1.Network
	at      time.Time
}

func security(flags, wpa, rsn uint32) netvmv1.Security { return wifisec.Security(flags, wpa, rsn) }

// active describes an active connection: a Wi-Fi one by its identifier,
// an Ethernet one by the MAC of its card.
func (m *manager) active(path dbus.ObjectPath, mac string, read propertyReader) *netvmv1.Active {
	a, err := read(path, nmActive)
	if err != nil {
		return nil
	}
	r := &netvmv1.Active{Ethernet: mac}
	if mac == "" {
		id := value[string](a, "Id")
		if m.given[id] == nil {
			return nil
		}
		r.Connection = id
	}
	switch value[uint32](a, "State") {
	case activeActivating:
		r.State = netvmv1.ActiveState_ACTIVE_STATE_CONNECTING
	case activeActivated:
		r.State = netvmv1.ActiveState_ACTIVE_STATE_CONNECTED
	case activeDeactivating:
		r.State = netvmv1.ActiveState_ACTIVE_STATE_DISCONNECTING
	default:
		return nil
	}
	return r
}

// followJoined tells in a, the active connection of the Wi-Fi card w,
// whether it was joined by WPA3. The settings it was joined by say it, never
// those saved, which fit may have changed since: "sae" there is WPA3 alone,
// whose exchange fails with an access point that does not know the password.
// Read once by connection. The caller holds m.mu.
func (m *manager) followJoined(w device, a *netvmv1.Active) {
	if a.GetState() != netvmv1.ActiveState_ACTIVE_STATE_CONNECTED {
		m.forgetJoined()
		return
	}
	n := m.given[a.Connection]
	if n == nil || n.Security != netvmv1.Security_SECURITY_PERSONAL {
		m.forgetJoined()
		return
	}
	if m.joined.active != w.active || m.joined.id != a.Connection {
		m.forgetJoined()
		var applied map[string]map[string]dbus.Variant
		var version uint64
		if err := m.conn.Object(nmName, w.path).Call(nmDevice+".GetAppliedConnection", 0, uint32(0)).Store(&applied, &version); err != nil {
			log.Printf("connection %s: how it was joined: %v", a.Connection, err)
			return
		}
		m.joined.active, m.joined.id = w.active, a.Connection
		m.joined.wpa3 = value[string](applied["connection"], "id") == a.Connection && value[string](applied["802-11-wireless-security"], "key-mgmt") == keyMgmtWPA3
	}
	a.Wpa3 = m.joined.wpa3
}

func (m *manager) forgetJoined() { m.joined.active, m.joined.id, m.joined.wpa3 = "", "", false }

// A disconnected network must leave neither a default route nor a
// reusable router announcement, even if the next router uses the same address.
func (m *manager) noUplink() {
	if m.primary != "" && m.pref64 != nil {
		m.pref64.clear()
	}
	m.primary = ""
	m.nat64.follow(nat64Want{})
}

// uplink is what the network gave the primary connection: in IPv4, or by
// the translation toward its NAT64 when it offers only IPv6 (nat64.go).
func (m *manager) uplink(primary dbus.ObjectPath, read propertyReader) *netvmv1.Uplink {
	if m.primary != "" && m.primary != primary {
		m.noUplink()
	}
	m.primary = primary
	a, err := read(primary, nmActive)
	if err != nil {
		m.noUplink()
		return nil
	}
	u := m.uplink4(a, read)
	w := nat64Wanted(a, u, read)
	w.connection = string(primary)
	if m.pref64 != nil && len(w.resolvers) > 0 {
		w.prefix = m.pref64.lookup(w.iface, w.router)
	}
	t := m.nat64.follow(w)
	if t == nil {
		return u
	}
	if u == nil {
		u = &netvmv1.Uplink{Wifi: value[string](a, "Type") == "802-11-wireless"}
	}
	// What leaves in IPv4 goes to tayga, the resolvers of the network by
	// their mapped addresses first.
	u.Gateway = taygaIPv4
	resolvers := t.mapped()
	for _, r := range u.Resolvers {
		if len(resolvers) < len(mappedResolvers) {
			resolvers = append(resolvers, r)
		}
	}
	u.Resolvers = resolvers
	return u
}

// nat64Wanted asks for the translation when the network offers IPv6 with a
// router and no way out in IPv4: no IPv4 router, or NetworkManager seeing
// no Internet in IPv4. Its test in IPv6 may fail too, limited, on a network
// whose IPv6 works (a box giving a local IPv4 without a way out, 11
// décembre 2026): a router advertisement or a DNS answer decides
// whether translation is possible. A captive portal keeps it
// off: the page comes first.
func nat64Wanted(a map[string]dbus.Variant, u *netvmv1.Uplink, read propertyReader) nat64Want {
	config := value[dbus.ObjectPath](a, "Ip6Config")
	if config == "" || config == "/" {
		return nat64Want{why: "no IPv6"}
	}
	c, err := read(config, nmIP6)
	if err != nil || value[string](c, "Gateway") == "" {
		return nat64Want{why: "no IPv6 router"}
	}
	devices, _ := a["Devices"].Value().([]dbus.ObjectPath)
	if len(devices) == 0 {
		return nat64Want{why: "no device"}
	}
	d, err := read(devices[0], nmDevice)
	if err != nil {
		return nat64Want{why: "device unreadable"}
	}
	// 1 none, 2 portal, 3 limited, 4 full (NMConnectivityState).
	four, six := value[uint32](d, "Ip4Connectivity"), value[uint32](d, "Ip6Connectivity")
	if four == 2 || six == 2 || (u != nil && u.Gateway != "" && ((four != 1 && four != 3) || (six != 3 && six != 4))) {
		return nat64Want{why: fmt.Sprintf("connectivity IPv4 %d, IPv6 %d", four, six)}
	}
	router, err := netip.ParseAddr(value[string](c, "Gateway"))
	if err != nil || !router.Is6() || router.Is4In6() || router.IsMulticast() || router.IsUnspecified() || router.IsLoopback() {
		return nat64Want{why: "invalid IPv6 router"}
	}
	w := nat64Want{why: "no IPv6 resolver", iface: value[string](d, "Interface"), router: router.WithZone("")}
	servers, _ := c["Nameservers"].Value().([][]byte)
	for _, s := range servers {
		if r, ok := netip.AddrFromSlice(s); ok && r.Is6() && !r.Is4In6() && !r.IsLinkLocalUnicast() && !r.IsMulticast() &&
			!r.IsLoopback() && !r.IsUnspecified() && !ownPrefix.Contains(r) && len(w.resolvers) < len(mappedResolvers) {
			w.resolvers = append(w.resolvers, r)
		}
	}
	if len(w.resolvers) > 0 {
		w.why = "IPv4 without a way out"
	}
	return w
}

// uplink4 is what the network gave the primary connection in IPv4, nil
// without an address.
func (m *manager) uplink4(a map[string]dbus.Variant, read propertyReader) *netvmv1.Uplink {
	config := value[dbus.ObjectPath](a, "Ip4Config")
	if config == "" || config == "/" {
		return nil
	}
	c, err := read(config, nmIP4)
	if err != nil {
		return nil
	}
	addresses, _ := c["AddressData"].Value().([]map[string]dbus.Variant)
	if len(addresses) == 0 {
		return nil
	}
	u := &netvmv1.Uplink{Address: fmt.Sprintf("%s/%d", value[string](addresses[0], "address"), value[uint32](addresses[0], "prefix")),
		Gateway: value[string](c, "Gateway"), Wifi: value[string](a, "Type") == "802-11-wireless"}
	if net.ParseIP(u.Gateway).To4() == nil {
		u.Gateway = ""
	}
	servers, _ := c["NameserverData"].Value().([]map[string]dbus.Variant)
	for _, s := range servers {
		if a := value[string](s, "address"); net.ParseIP(a).To4() != nil && len(u.Resolvers) < 4 {
			u.Resolvers = append(u.Resolvers, a)
		}
	}
	// The time servers of the network, if its DHCP gives any.
	if dhcp := value[dbus.ObjectPath](a, "Dhcp4Config"); dhcp != "" && dhcp != "/" {
		if d, err := read(dhcp, nmDHCP4); err == nil {
			options, _ := d["Options"].Value().(map[string]dbus.Variant)
			ntp, _ := options["ntp_servers"].Value().(string)
			for _, s := range strings.Fields(ntp) {
				if net.ParseIP(s).To4() != nil && len(u.Ntp) < 4 {
					u.Ntp = append(u.Ntp, s)
				}
			}
		}
	}
	return u
}

// run carries out a command of osixia-atoll-agent.
func (m *manager) run(c *netvmv1.Command) netvmv1.Failure {
	if c.GetCheckConnectivity() != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if m.conn.Object(nmName, nmPath).CallWithContext(ctx, nmName+".CheckConnectivity", 0).Err != nil {
			return netvmv1.Failure_FAILURE_FAILED
		}
		return netvmv1.Failure_FAILURE_UNSPECIFIED
	}
	wifi := m.devices(deviceWiFi)
	switch a := c.Action.(type) {
	case *netvmv1.Command_Scan:
		if len(wifi) == 0 {
			return netvmv1.Failure_FAILURE_NOT_FOUND
		}
		// A search already in progress, such as the one of a card just
		// turned on, takes this one: NetworkManager (1.28 and later)
		// refuses a search only when the card cannot search, with the
		// same error name (NotAllowed) for every reason.
		m.mu.Lock()
		already := m.scanning
		if !already {
			m.scanning, m.lastScan, m.scanUntil = true, wifi[0].lastScan, time.Now().Add(scanFor)
		}
		m.mu.Unlock()
		if err := m.conn.Object(nmName, wifi[0].path).Call(nmWireless+".RequestScan", 0, map[string]dbus.Variant{}).Err; err != nil {
			m.mu.Lock()
			m.scanning = already
			m.mu.Unlock()
			return netvmv1.Failure_FAILURE_FAILED
		}
	case *netvmv1.Command_Connect:
		path, ok := m.wifiConnections()[a.Connect.Connection]
		if len(wifi) == 0 || !ok {
			return netvmv1.Failure_FAILURE_NOT_FOUND
		}
		m.mu.Lock()
		delete(m.refused, a.Connect.Connection)
		m.left.Store(0)
		// The method of the network as it is now in range.
		m.networks(wifi[0])
		m.fit()
		m.mu.Unlock()
		id, card := a.Connect.Connection, wifi[0].path
		changes, stop := m.watch(card)
		defer stop()
		// NetworkManager joins a network given by itself as soon as it is
		// in range: starting again would only cut that attempt short.
		if current, state := m.activeID(card); current == id && state > deviceDisconnected && state <= deviceActivated {
			return m.wait(card, id, changes)
		}
		if err := m.conn.Object(nmName, nmPath).Call(nmName+".ActivateConnection", 0, path, card, dbus.ObjectPath("/")).Err; err != nil {
			return netvmv1.Failure_FAILURE_FAILED
		}
		return m.wait(card, id, changes)
	case *netvmv1.Command_Disconnect:
		if len(wifi) == 0 {
			return netvmv1.Failure_FAILURE_NOT_FOUND
		}
		if wifi[0].active == "" {
			return netvmv1.Failure_FAILURE_UNSPECIFIED
		}
		if m.conn.Object(nmName, wifi[0].path).Call(nmDevice+".Disconnect", 0).Err != nil {
			return netvmv1.Failure_FAILURE_FAILED
		}
	default:
		return netvmv1.Failure_FAILURE_FAILED
	}
	return netvmv1.Failure_FAILURE_UNSPECIFIED
}

// joinTime bounds a connection to a network: its secrets, then its
// address.
const joinTime = 45 * time.Second

// wifiDHCPTime bounds the wait for an address of a Wi-Fi network, well
// within joinTime.
const wifiDHCPTime = 30 * time.Second

// watch follows the changes of state of the device path until stop: a
// state that lasts a tenth of a second, as a failure before NetworkManager
// joins another network, is not missed.
func (m *manager) watch(path dbus.ObjectPath) (changes <-chan *dbus.Signal, stop func()) {
	ch := make(chan *dbus.Signal, 64)
	match := []dbus.MatchOption{dbus.WithMatchObjectPath(path), dbus.WithMatchInterface(nmDevice), dbus.WithMatchMember("StateChanged")}
	_ = m.conn.AddMatchSignal(match...)
	m.conn.Signal(ch)
	return ch, func() { m.conn.RemoveSignal(ch); _ = m.conn.RemoveMatchSignal(match...) }
}

// activeID is the connection the device path uses, empty for none.
func (m *manager) activeID(path dbus.ObjectPath) (string, uint32) {
	props, err := getAll(m.conn, path, nmDevice)
	if err != nil {
		return "", 0
	}
	active := value[dbus.ObjectPath](props, "ActiveConnection")
	if active == "" || active == "/" {
		return "", value[uint32](props, "State")
	}
	a, err := getAll(m.conn, active, nmActive)
	if err != nil {
		return "", value[uint32](props, "State")
	}
	return value[string](a, "Id"), value[uint32](props, "State")
}

// wait waits for the Wi-Fi card path to join the network of connection id,
// or to fail: joining another one, chosen by NetworkManager meanwhile, is a
// failure too.
func (m *manager) wait(path dbus.ObjectPath, id string, changes <-chan *dbus.Signal) netvmv1.Failure {
	if current, state := m.activeID(path); current == id && state == deviceActivated {
		return netvmv1.Failure_FAILURE_UNSPECIFIED
	}
	deadline := time.After(joinTime)
	for {
		select {
		case <-deadline:
			return netvmv1.Failure_FAILURE_TIMEOUT
		case s := <-changes:
			if s.Path != path || s.Name != nmDevice+".StateChanged" || len(s.Body) != 3 {
				continue
			}
			state, _ := s.Body[0].(uint32)
			reason, _ := s.Body[2].(uint32)
			switch state {
			case deviceActivated:
				if current, _ := m.activeID(path); current == id {
					return netvmv1.Failure_FAILURE_UNSPECIFIED
				}
				return netvmv1.Failure_FAILURE_FAILED
			case deviceFailed:
				switch reason {
				case reasonNoSecrets, reasonSupplicantGone:
					if passwordRefused(reason, m.left.Load()) {
						return netvmv1.Failure_FAILURE_REFUSED
					}
					return netvmv1.Failure_FAILURE_FAILED
				case reasonSSIDNotFound:
					return netvmv1.Failure_FAILURE_NOT_FOUND
				case reasonNoAddress:
					return netvmv1.Failure_FAILURE_NO_ADDRESS
				case reasonSupplicantTimeout:
					return netvmv1.Failure_FAILURE_TIMEOUT
				}
				return netvmv1.Failure_FAILURE_FAILED
			}
		}
	}
}

func getAll(conn *dbus.Conn, path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
	var props map[string]dbus.Variant
	err := conn.Object(nmName, path).Call("org.freedesktop.DBus.Properties.GetAll", 0, iface).Store(&props)
	return props, err
}

func value[T any](m map[string]dbus.Variant, key string) T {
	var zero T
	v, ok := m[key]
	if !ok {
		return zero
	}
	t, _ := v.Value().(T)
	return t
}

var errNoBus = errors.New("bus: no socket")

// waitFor waits for path to exist.
func waitFor(path string) error {
	for range 250 {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errNoBus
}

// weakForbidden tells whether the configuration forbids the networks of
// weak security. The caller holds m.mu.
func (m *manager) weakForbidden() bool {
	return m.config != nil && m.config.WeakForbidden
}

// hostname is the name the cards give in DHCP, empty for none. The caller
// holds m.mu.
func (m *manager) hostname() string {
	if m.config == nil {
		return ""
	}
	return m.config.DhcpHostname
}

// dhcpIPv4 are the IPv4 settings of a connection that takes its address
// from the network: it gives hostname in DHCP (option 12), checked by
// ValidateConfig, or no name at all, never that of the VM.
func dhcpIPv4(hostname string) map[string]dbus.Variant {
	ipv4 := map[string]dbus.Variant{"method": dbus.MakeVariant("auto"), "dhcp-send-hostname": dbus.MakeVariant(hostname != "")}
	if hostname != "" {
		ipv4["dhcp-hostname"] = dbus.MakeVariant(hostname)
	}
	return ipv4
}

// autoIPv6 takes the IPv6 address of the network, by its router or DHCPv6,
// for a network that offers only IPv6 (ARCHITECTURE.md 11.6.3): temporary
// addresses preferred, which the network cannot follow the computer by, as
// the DHCP identifier renewed at each start.
func autoIPv6(hostname string) map[string]dbus.Variant {
	ipv6 := map[string]dbus.Variant{"method": dbus.MakeVariant("auto"), "ip6-privacy": dbus.MakeVariant(int32(2)),
		"addr-gen-mode": dbus.MakeVariant(int32(1)), "dhcp-send-hostname": dbus.MakeVariant(hostname != "")}
	if hostname != "" {
		ipv6["dhcp-hostname"] = dbus.MakeVariant(hostname)
	}
	return ipv6
}

// hostnameFile is where NetworkManager reads the name of the VM, which the
// connection it makes by itself for a card without settings gives in DHCP.
const hostnameFile = "/etc/hostname"

// writeHostname gives that connection the name, or none when it is empty.
func writeHostname(hostname string) error {
	if hostname == "" {
		if err := os.Remove(hostnameFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return write(hostnameFile, hostname+"\n")
}

// weak tells whether a personal network is of weak security: WPA, or WPA2
// whose pairwise cipher is TKIP only, or whose group cipher is TKIP.
func weak(wpa, rsn uint32) bool { return wifisec.Weak(wpa, rsn) }
