// Package settings defines the network and peripheral state shown by the
// host interface, and the backend that provides it: the host itself (NetworkManager, BlueZ, USB devices).
package settings

import (
	"github.com/osixia/atoll/contracts/devices"

	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Network is a Wi-Fi network. Saved networks connect without a password.
// Bars is the signal in four groups, from 0 to 3, which the list is sorted
// by: the strength varies all the time, its group seldom. Refused tells that
// the network refused its saved password, which may have changed.
type Network struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Active   bool   `json:"active"`
	Signal   int    `json:"signal"`
	Bars     int    `json:"bars"`
	Security string `json:"security"`
	Saved    bool   `json:"saved"`
	Refused  bool   `json:"refused"`
	// Failed tells that the sign-in the person asked for failed, not because of
	// its password.
	Failed bool `json:"failed,omitempty"`
	// Connecting tells that the computer is joining the network.
	Connecting bool `json:"connecting"`
	// Weak tells that the network is little protected: open, or of weak
	// security (WPA, WPA2 with TKIP); Forbidden, that the configuration of
	// the computer does not let it join such a network.
	Weak      bool `json:"weak"`
	Forbidden bool `json:"forbidden"`
	// Provided is the sign-in to this enterprise network that the
	// organisation gives, without the identity and password of the person;
	// nil when it gives none, for example on the network of another
	// organisation.
	Provided *EnterpriseServer `json:"provided,omitempty"`
	// Organization: a Wi-Fi of the organisation (policy wifiNetworks), its
	// password, or the server of an enterprise one, the policy's; Imposed,
	// neither changed nor forgotten.
	Organization bool `json:"organization,omitempty"`
	Imposed      bool `json:"imposed,omitempty"`
	// Certificate: joined by the certificate of this computer, nothing asked
	// of the person.
	Certificate bool `json:"certificate,omitempty"`
	// NoAddress: the network accepted the password but gave no address the
	// last time; Address is its fixed address, none for the automatic.
	NoAddress bool             `json:"noAddress,omitempty"`
	Address   *EthernetAddress `json:"address,omitempty"`
	// AddressGiven: the MDM gives Address; AddressClosed: the person neither
	// enters one nor goes back to the automatic.
	AddressGiven  bool `json:"addressGiven,omitempty"`
	AddressClosed bool `json:"addressClosed,omitempty"`
}

// EnterpriseServer is how an enterprise network checks its sign-in: the
// method and the domain of the authentication server, whose certificate the
// host checks before sending the password.
type EnterpriseServer struct {
	Method string `json:"method"`
	Domain string `json:"domain"`
}

// SecurityEnterprise is the security of an enterprise (802.1X) network.
const SecurityEnterprise = "Entreprise"

// Enterprise sign-in methods: PEAP with MSCHAPv2 inside, TTLS with PAP
// inside.
const (
	MethodPEAP = "peap"
	MethodTTLS = "ttls"
)

// EnterpriseLogin is the sign-in to an enterprise Wi-Fi network. Domain is
// the name of the authentication server: its certificate must be issued for
// this domain by an authority the host trusts, so that a fake access point
// never receives the password.
// OtherWiFi is a network typed by its name (« Autre réseau »): its
// password, or the account of the person, or neither for an open one.
type OtherWiFi struct {
	Name       string           `json:"name"`
	Hidden     bool             `json:"hidden"`
	Password   string           `json:"password"`
	Enterprise *EnterpriseLogin `json:"enterprise"`
}

type EnterpriseLogin struct {
	Method   string `json:"method"`
	Identity string `json:"identity"`
	Password string `json:"password"`
	Domain   string `json:"domain"`
}

// Check validates a sign-in before it is sent.
func (l EnterpriseLogin) Check() error {
	switch {
	case l.Method != MethodPEAP && l.Method != MethodTTLS:
		return errors.New("Méthode de connexion inconnue.")
	case strings.TrimSpace(l.Identity) == "" || l.Password == "":
		return errors.New("Saisissez votre identifiant et votre mot de passe.")
	case !validDomain(l.Domain):
		return errors.New("Saisissez le domaine du serveur d’authentification, par exemple radius.exemple.fr.")
	}
	return nil
}

// validDomain accepts a host name: labels of letters, digits and hyphens,
// with at least one dot.
func validDomain(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(domain) > 253 || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// SortNetworks keeps the list steady: the network joined or being joined
// first, then by group, then by name.
func SortNetworks(list []Network) {
	SortBySignal(list, func(n Network) SignalOrder {
		return SignalOrder{Priority: ConnectionPriority(n.Active || n.Connecting, false), Level: n.Bars, Name: n.Name, ID: n.ID}
	})
}

// SavedNetwork is a Wi-Fi network the station joins again without asking,
// in range or not, named by its ID as Network is. Secured tells that it
// keeps a password or a sign-in, which forgetting it loses.
type SavedNetwork struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Secured bool   `json:"secured"`
	// Imposed by the organisation: not forgotten.
	Imposed bool `json:"imposed,omitempty"`
}

// SortSaved sorts the saved networks by name.
func SortSaved(list []SavedNetwork) {
	SortBySignal(list, func(n SavedNetwork) SignalOrder {
		return SignalOrder{Name: n.Name, ID: n.ID}
	})
}

type WiFiRadio struct {
	Present         bool `json:"present"`
	Enabled         bool `json:"enabled"`
	HardwareEnabled bool `json:"hardwareEnabled"`
	CanEnable       bool `json:"canEnable"`
	CanDisable      bool `json:"canDisable"`
	// Scanning is a search for networks in progress.
	Scanning bool `json:"scanning"`
}

type EthernetInterface struct {
	Name       string `json:"name"`
	Connection string `json:"connection"`
	Status     string `json:"status"`
	Connected  bool   `json:"connected"`
	Enabled    bool   `json:"enabled"`
	Carrier    bool   `json:"carrier"`
	Managed    bool   `json:"managed"`
	CanToggle  bool   `json:"canToggle"`
	// Relayed by the host to the network VM: less protected than a card given
	// whole. Forbidden on this computer, it stays off.
	Relayed bool `json:"relayed"`
	// USB: on USB, such as the port of a dock.
	USB       bool `json:"usb"`
	Forbidden bool `json:"forbidden"`
	// Only with the network VM: a fixed address and an account (802.1X)
	// can be set (ARCHITECTURE.md 11.6.3).
	CanConfigure bool `json:"canConfigure"`
	// Plugged in, no address came from the network: the interface offers a
	// fixed address, or an account when the network asked one (AsksLogin).
	NoAddress bool `json:"noAddress"`
	AsksLogin bool `json:"asksLogin"`
	// The fixed address, nil for the automatic; the account, without its
	// password, empty for none, Refused when the network refused it.
	Address  *EthernetAddress `json:"address,omitempty"`
	Identity string           `json:"identity,omitempty"`
	Refused  bool             `json:"refused"`
	// The fixed address does not reach Internet: perhaps that of another
	// network.
	Unreachable bool `json:"unreachable"`
	// Certificate: its network asks for the certificate of this computer,
	// nothing of the person.
	Certificate bool `json:"certificate,omitempty"`
	// As for a Wi-Fi network (Network).
	AddressGiven  bool `json:"addressGiven,omitempty"`
	AddressClosed bool `json:"addressClosed,omitempty"`
}

// EthernetAddress is a fixed IPv4 address, as written: the mask as a length
// or dotted; an empty gateway is the first address of the network, no DNS
// the gateway.
type EthernetAddress struct {
	Address string   `json:"address"`
	Mask    string   `json:"mask"`
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
}

// Tunnel link states (ARCHITECTURE.md 9.2 and 9.3).
const (
	LinkOff        = "off"
	LinkConnecting = "connecting"
	LinkFailed     = "failed"
	LinkOn         = "on"
	LinkInternal   = "internal"
	// LinkAway: a connection for the office only, the computer elsewhere.
	LinkAway = "away"
)

// Probe results of the optional internal probe (ARCHITECTURE.md 9.1).
const (
	ProbeNone        = ""
	ProbeReachable   = "reachable"
	ProbeUnreachable = "unreachable"
)

// Use attributes a tunnel to an environment (ARCHITECTURE.md 9.1), by its
// identifier, or to the computer (agentclient.HostEnvironment): the
// interface shows its name. A required use is always on, the environment
// cannot turn it off ("Obligatoire"); the others are turned on or off by
// the environment (On, "Au choix").
type Use struct {
	Environment string `json:"environment"`
	Required    bool   `json:"required"`
	On          bool   `json:"on"`
}

type Tunnel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Uses []Use  `json:"uses"`
	// Probed tells whether the tunnel has a probe, whose result is Probe.
	Probed  bool   `json:"probed"`
	Probe   string `json:"probe"`
	Link    string `json:"link"`
	Failure string `json:"failure"`
	// Office: a private network reached on site only, without a remote
	// connection; Via names its remote connection otherwise.
	Office bool   `json:"office"`
	Via    string `json:"via"`
	// Idle: no running environment uses it, its tunnel stays down.
	Idle bool `json:"idle"`
	// Waits: a private network of the organisation that waits for the
	// account of the person (WaitsAccount) or for the enrolment of this
	// computer (WaitsEnrolment), its tunnel down meanwhile.
	Waits string `json:"waits,omitempty"`
}

const (
	WaitsAccount   = "account"
	WaitsEnrolment = "enrolment"
)

// Required reports whether an environment requires the tunnel; an empty
// environment asks whether any environment does.
func (t Tunnel) Required(environment string) bool {
	return slices.ContainsFunc(t.Uses, func(u Use) bool {
		return u.Required && (environment == "" || u.Environment == environment)
	})
}

// Active reports whether the environment uses the tunnel now: required, or
// turned on.
func (t Tunnel) Active(environment string) bool {
	return slices.ContainsFunc(t.Uses, func(u Use) bool { return (u.Required || u.On) && u.Environment == environment })
}

// PortalCheck is the captive portal test of the policy (ARCHITECTURE.md
// 9.4): a plain HTTP address of the organisation that answers exactly
// Answer, spaces around aside, when nothing intercepts the traffic. The
// page of a portal opens on the same address, which the portal redirects to
// its sign-in page. Without an address, nothing is detected by this test.
type PortalCheck struct {
	URL    string
	Answer string
}

// Validate refuses an address that is not plain HTTP: a portal cannot
// intercept HTTPS without failing the check of the certificate.
func (c PortalCheck) Validate() error {
	if c.URL == "" {
		return nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("adresse de test des portails captifs invalide, en HTTP clair attendue : %q", c.URL)
	}
	if strings.TrimSpace(c.Answer) == "" {
		return errors.New("réponse attendue de l’adresse de test des portails captifs manquante")
	}
	return nil
}

// Portal is the captive portal step (ARCHITECTURE.md 9.4).
type Portal struct {
	Detected bool   `json:"detected"`
	Open     bool   `json:"open"`
	Network  string `json:"network"`
	// Unavailable: this computer cannot show its page (no portal VM, or no
	// firewall VM for it to go out through, ARCHITECTURE.md 9.4).
	Unavailable bool `json:"unavailable"`
	PagesOff    bool `json:"pagesOff,omitempty"`
	// Refused: the policy keeps its page from opening; Unavailable too.
	Refused bool `json:"refused,omitempty"`
}

// Device kinds. Keyboards, mice and USB audio devices stay on the host.
// USB cameras have a dedicated permission and are assigned exclusively.
const (
	KindStorage   = devices.KindStorage
	KindSmartcard = devices.KindSmartcard
	KindPrinter   = devices.KindPrinter
	KindKeyboard  = devices.KindKeyboard
	KindMouse     = devices.KindMouse
	KindNetwork   = devices.KindNetwork
	KindAudio     = devices.KindAudio
	KindCamera    = devices.KindCamera
	KindPhone     = devices.KindPhone
	KindComputer  = devices.KindComputer
	// KindAdapter is a host adapter on USB, such as the Bluetooth one: it
	// serves the host.
	KindAdapter = devices.KindAdapter
	// KindDock is a device lent to the computer, such as the chip of a
	// DisplayLink dock (Lend).
	KindDock = devices.KindDock
	// KindUPS is a UPS, which the computer reads.
	KindUPS = devices.KindUPS
	// KindOther is an identified device of no listed kind, such as a
	// security key; KindUnknown one whose function cannot be established,
	// such as a vendor-specific device that may hide a network function.
	KindOther   = devices.KindOther
	KindUnknown = devices.KindUnknown
	// KindSecurityKey is only shown (devices.ShownKind).
	KindSecurityKey = devices.KindSecurityKey
)

// Device buses.
const (
	BusUSB       = devices.BusUSB
	BusBluetooth = devices.BusBluetooth
)

// Destination is where a device that just appears goes (ARCHITECTURE.md
// 10.4), environments named by their identifier: the only running environment, since plugging the device means
// using it; with several running, the environment where it was last used,
// if it runs. The policy, given as allowed, limits both. Empty means that the
// device waits on the host for the user's choice. The last environment rests
// on the identity the device declares: a convenience, never a permission.
func Destination(allowed, running []string, last string) string {
	switch {
	case len(running) == 1:
		if slices.Contains(allowed, running[0]) {
			return running[0]
		}
	case last != "" && slices.Contains(running, last) && slices.Contains(allowed, last):
		return last
	}
	return ""
}

// DeviceRef, Rules and the kinds the rules turn off are shared with
// osixia-atoll-agent (contracts/devices).
type (
	DeviceRef = devices.Ref
	Rules     = devices.Rules
)

// KindKey names a kind of a bus in Rules.Off, such as "usb/storage".
func KindKey(bus, kind string) string { return devices.KindKey(bus, kind) }

var HardenedKinds = devices.HardenedKinds

// NotOffered is the refusal of a device the person turned off in the
// devices page, by the black list: never offered to the islets.
const NotOffered = devices.NotOffered

// Hardening is what the user hardens of the device policy, never more than
// the policy allows: the rules of the station, for every environment, and
// for each environment, by identifier, its buses and its rules. Nil functions
// harden nothing.
type Hardening struct {
	// Disabled is the global restriction from the trusted osixia-atoll-agent.
	Disabled func(d Device) string
	// Station tells why the rules of the station refuse a device, empty
	// when they do not.
	Station func(d Device) string
	// Bus tells whether an environment may receive devices of a bus; an
	// unknown one may not.
	Bus func(environment, bus string) bool
	// Environment tells whether the rules of an environment let a device in;
	// an unknown one lets none.
	Environment func(environment string, d Device) bool
	// Ask tells that no device goes by itself to an environment: neither
	// when it appears nor when the one it last served starts; it waits on
	// the host for the person's choice.
	Ask func() bool
}

// Asks tells whether the devices wait for the person's choice.
func (h Hardening) Asks() bool { return h.Ask != nil && h.Ask() }

// Refusal tells why the station refuses a device the policy allows.
func (h Hardening) Refusal(d Device) string {
	if h.Disabled != nil {
		if reason := h.Disabled(d); reason != "" {
			return reason
		}
	}
	if h.Station == nil {
		return ""
	}
	reason := h.Station(d)
	// Camera permission is set only per environment, except a camera turned
	// off in the devices page. Ignore any obsolete camera restriction
	// stored in the station's generic USB rules.
	if d.Kind == KindCamera && reason != NotOffered {
		return ""
	}
	return reason
}

// DeviceAccess is the optional global guest-access control of osixia-atoll-agent,
// kept whoever holds the USB, the USB VM or the computer (ARCHITECTURE.md 10.4).
// Host input and the host's controlled audio/network paths remain available.
type DeviceAccess struct {
	Available         bool `json:"available"`
	USBEnabled        bool `json:"usbEnabled"`
	CameraEnabled     bool `json:"cameraEnabled"`
	MicrophoneEnabled bool `json:"microphoneEnabled"`
	SpeakersEnabled   bool `json:"speakersEnabled"`
	// MicrophoneImposed, SpeakersImposed, USBImposed and CameraImposed: cut by the policy, the person
	// may not give them back.
	MicrophoneImposed bool `json:"microphoneImposed,omitempty"`
	SpeakersImposed   bool `json:"speakersImposed,omitempty"`
	USBImposed        bool `json:"usbImposed,omitempty"`
	CameraImposed     bool `json:"cameraImposed,omitempty"`
}

// BusAllows reports whether an environment may receive devices of a bus.
func (h Hardening) BusAllows(environment, bus string) bool {
	return h.Bus == nil || h.Bus(environment, bus)
}

// Allows reports whether an environment may receive a device the station
// accepts.
func (h Hardening) Allows(environment string, d Device) bool {
	return (d.Kind == KindCamera || h.BusAllows(environment, d.Bus)) && (h.Environment == nil || h.Environment(environment, d))
}

// Keep removes from the environments the policy allows a device in those
// that do not let it in.
func (h Hardening) Keep(allowed []string, d Device) []string {
	return slices.DeleteFunc(slices.Clone(allowed), func(e string) bool { return !h.Allows(e, d) })
}

// USBAddress is where a USB device is plugged now: its bus and device
// numbers, which the kernel gives again at each plug, or for a device of the
// USB system VM its reference there (agentipc.USBRef, ARCHITECTURE.md
// 11.6.1).
type USBAddress struct {
	Bus, Device int
	// Mark tells a device of the computer from another at the same address
	// (agentipc.HostUSBMark): osixia-atoll-agent gives no other one.
	Mark string
	VM   string
}

// Place is the address alone, by which the VMs name what they hold.
func (a USBAddress) Place() USBAddress { a.Mark = ""; return a }

// IsInput reports whether a kind is a keyboard or a mouse.
func IsInput(kind string) bool { return kind == KindKeyboard || kind == KindMouse }

// Device is a USB or Bluetooth peripheral. Both follow the same attribution
// rules: Allowed lists the environments the policy allows it in, Refusal says
// why the policy refuses it, Attached is the environment using it (empty
// while it is on the host) and Last the environment where it was last used,
// until the user removes it from there (see Destination); all three name
// the environments by identifier, never by their name, which changes. A USB device is present while plugged; a
// Bluetooth device while connected, which requires pairing.
type Device struct {
	ID string `json:"id"`
	// Name is the type this computer recognises, Announced the name the device
	// gives itself, shown apart, and Label what a sentence calls it
	// (LabelDevices).
	Name      string `json:"name"`
	Announced string `json:"announced,omitempty"`
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	// SecurityKey tells it is shown as a security key, its Kind, which the
	// rules follow, unchanged (devices.ShownKind).
	SecurityKey bool `json:"securityKey,omitempty"`
	// Identity is what the device declares about itself, for the lists of
	// rules (DeviceRef).
	Identity string   `json:"identity"`
	Bus      string   `json:"bus"`
	Allowed  []string `json:"allowed"`
	Refusal  string   `json:"refusal"`
	// Hardened tells that the refusal comes from the rules of the station,
	// not from the policy.
	Hardened bool `json:"hardened"`
	// NotOffered tells that the person turned it off in the devices page:
	// never offered to the islets (Rules.Deny of the station).
	NotOffered bool   `json:"notOffered"`
	Attached   string `json:"attached"`
	Last       string `json:"last"`
	Paired     bool   `json:"paired"`
	Connected  bool   `json:"connected"`
	// USBVM tells a device of the USB system VM, rather than of the
	// computer or of Bluetooth (ARCHITECTURE.md 11.6.1).
	USBVM bool `json:"usbVM,omitempty"`
	// Heard tells a Bluetooth device the current search hears, its signal
	// known (RSSI); Bars is its level then, from 0 to 3, as the Wi-Fi
	// networks. A paired device not heard during a search is out of range.
	Heard bool `json:"heard,omitempty"`
	Bars  int  `json:"bars,omitempty"`
	// Waiting tells a keyboard of the USB system VM plugged in during the
	// session: it types nothing until the person accepts it, with a device
	// already accepted (ARCHITECTURE.md 11.6.1).
	// Ignored tells a device the person left on the computer, without question,
	// until it is plugged in or connected again; it can still go to an
	// environment.
	Ignored bool `json:"ignored"`
	Waiting bool `json:"waiting"`
	// Declined tells such a keyboard the person refused: it types nothing and
	// is no longer asked about, until accepted after all or plugged in again.
	Declined bool `json:"declined"`
	// Code is the code that accepts such a keyboard, typed on it then Enter;
	// empty after too many wrong codes.
	Code string `json:"code"`
	// Typed are the digits typed on it so far, Failures the wrong codes.
	Typed    string `json:"typed"`
	Failures int    `json:"failures"`
	// PairingCode is the code to type on a Bluetooth keyboard while it pairs,
	// then Enter; PairingEntered the digits typed so far.
	PairingCode    string `json:"pairingCode"`
	PairingEntered int    `json:"pairingEntered"`
	// PairingConfirm: the device shows PairingCode too, the person compares.
	PairingConfirm bool `json:"pairingConfirm"`
	// Lend is where the lending of a device only the computer can drive
	// stands (ARCHITECTURE.md 11.6.1): "waiting" for the person, "preparing",
	// "lent", "ignored", "refused" or "failed", LendReason telling why for
	// the last two; empty for the other devices.
	Lend       string `json:"lend,omitempty"`
	LendReason string `json:"lendReason,omitempty"`
	// LendRemembered: lent without question, the person having chosen « Ne
	// plus demander »; LendIdentity names it for forgetting it.
	LendRemembered bool   `json:"lendRemembered,omitempty"`
	LendIdentity   string `json:"lendIdentity,omitempty"`
	// Streaming: a camera given to an environment that sends it images now,
	// as osixia-atoll-agent counts them (ARCHITECTURE.md 10.7).
	Streaming bool `json:"streaming,omitempty"`
}

// AsksKeyboard reports whether the question of a device is that of its
// keyboard, asked on the computer it types for: only a device that can go
// to no islet. One that can, such as a smartcard reader with a keyboard,
// goes whole to the islet chosen, and is asked about there.
func (d Device) AsksKeyboard() bool { return d.Waiting && len(d.Allowed) == 0 }

// Pending reports whether a present device waits on the host for the user's
// choice.
func (d Device) Pending() bool {
	return d.Connected && d.Refusal == "" && (d.AsksKeyboard() || d.Lend == "waiting" || len(d.Allowed) > 0 && d.Attached == "" && !d.Ignored)
}

// Bluetooth is the host adapter: Present is false without any adapter.
type Bluetooth struct {
	Present     bool `json:"present"`
	Enabled     bool `json:"enabled"`
	Discovering bool `json:"discovering"`
}

// Snapshot is the network and peripheral part of the interface state.
// On the host, the tunnels without a policy and the attribution of devices
// to VMs that the prototype does not drive yet are not real.
type Snapshot struct {
	// LinkLevel describes the connection before applying each environment's
	// network policy, for the bars only.
	LinkLevel     NetworkLevel        `json:"-"`
	Networks      []Network           `json:"networks"`
	SavedNetworks []SavedNetwork      `json:"savedNetworks"`
	NetworkError  string              `json:"networkError"`
	WiFiRadio     WiFiRadio           `json:"wifiRadio"`
	Ethernet      []EthernetInterface `json:"ethernet"`
	EthernetError string              `json:"ethernetError"`
	Tunnels       []Tunnel            `json:"tunnels"`
	Portal        Portal              `json:"portal"`
	// Internet is what the test of connectivity found (ARCHITECTURE.md 9.4):
	// "full", "limited" (connected, the Internet not answering), "portal",
	// "ipv6Only" (no translation for Atoll), "none", or empty before any test.
	Internet     string    `json:"internet"`
	Devices      []Device  `json:"devices"`
	DevicesError string    `json:"devicesError"`
	Bluetooth    Bluetooth `json:"bluetooth"`
}

// NetworkLevel is the network state of one environment, shown by the Osixia Atoll
// bar (ARCHITECTURE.md 9.5). It never reaches the guests.
type NetworkLevel string

const (
	// NetworkUnknown: the state cannot be read.
	NetworkUnknown NetworkLevel = "unknown"
	// NetworkNone: the environment has no network profile, hence no indicator.
	NetworkNone NetworkLevel = "none"
	// NetworkConnected: the environment network works.
	NetworkConnected NetworkLevel = "connected"
	// NetworkConnecting: a required tunnel is connecting or retrying.
	NetworkConnecting NetworkLevel = "connecting"
	// NetworkError: the environment network is blocked.
	NetworkError NetworkLevel = "error"
	// NetworkActionRequired: a captive portal is detected.
	NetworkActionRequired NetworkLevel = "action-required"
)

// PeripheralLevel is the USB or Bluetooth state of one environment, shown by
// the Osixia Atoll bar (ARCHITECTURE.md 10.4). It never reaches the guests.
type PeripheralLevel string

const (
	// PeripheralUnknown: the state cannot be read.
	PeripheralUnknown PeripheralLevel = "unknown"
	// PeripheralNone: the policy does not allow this bus in the environment.
	PeripheralNone PeripheralLevel = "none"
	// PeripheralReady: no choice is awaited.
	PeripheralReady PeripheralLevel = "ready"
	// PeripheralPending: a device allowed for the environment awaits the
	// user's choice.
	PeripheralPending PeripheralLevel = "pending"
	// PeripheralOff: the host adapter is off (Bluetooth only).
	PeripheralOff PeripheralLevel = "off"
)

// Backend provides and changes the network and peripheral settings.
type Backend interface {
	// Run follows the settings until ctx ends, calling changed after a change
	// that no call reported.
	Run(ctx context.Context, changed func())
	Snapshot() Snapshot
	PeripheralLevel(s Snapshot, environment, bus string) PeripheralLevel
	// Harden sets what the user hardens of the device policy and takes back
	// to the host the devices of the environments that no longer let them in.
	Harden(h Hardening) error

	SetWiFiEnabled(enabled bool) error
	RefreshWiFi() error
	ConnectWiFi(id, password string) error
	ConnectEnterpriseWiFi(id string, login EnterpriseLogin) error
	// JoinOtherWiFi joins a network typed by its name, masked or out of
	// range: saved even when not found, joined once in range.
	JoinOtherWiFi(other OtherWiFi) error
	DisconnectWiFi() error
	// ForgetWiFi forgets a saved network, with its password; the network
	// joined is left.
	ForgetWiFi(id string) error
	SetEthernetEnabled(name string, enabled bool) error
	// SetEthernetAddress gives the card name a fixed address, or takes it
	// back to the automatic (nil); SetEthernetLogin, the account it signs in
	// with (802.1X), or none (nil).
	SetEthernetAddress(name string, address *EthernetAddress) error
	SetEthernetLogin(name string, login *EnterpriseLogin) error
	// SetWiFiAddress gives the saved Wi-Fi network id a fixed address, or
	// takes it back to the automatic (nil), and joins it again.
	SetWiFiAddress(id string, address *EthernetAddress) error
	SetAllEthernetEnabled(enabled bool) error
	SetTunnelEnabled(id, environment string, enabled bool) error
	RetryTunnels() error
	SetPortalOpen(open bool) error
	CheckPortal() error

	// AttachDevice gives a device to an environment, which it remembers;
	// DetachDevice puts it back on the host, ignored, and forgets that
	// environment.
	AttachDevice(id, environment string) error
	DetachDevice(id string) error
	// BorrowDevice takes a device from its environment for an operation of
	// the computer; GiveDeviceBack gives it back.
	BorrowDevice(id string) error
	GiveDeviceBack(id string)
	// IgnoreDevice leaves a waiting device on the computer, without question,
	// until it is plugged in or connected again.
	IgnoreDevice(id string) error
	SetBluetoothEnabled(enabled bool) error
	ScanBluetooth() error
	PairBluetooth(id string) error
	// ConfirmBluetooth answers whether the code a device shows while it pairs
	// is the same as the one shown (Device.PairingConfirm).
	ConfirmBluetooth(id string, same bool) error
	SetBluetoothConnected(id string, connected bool) error
	ForgetBluetooth(id string) error
}
