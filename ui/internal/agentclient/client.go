// Package agentclient is the unprivileged adapter to osixia-atoll-agent's bounded API.
package agentclient

import (
	"context"
	"crypto/ed25519"
	"errors"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/settings"
	"google.golang.org/protobuf/proto"
)

type Config struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Addresses  []string `json:"addresses"`
	PeerKey    string   `json:"peerKey"`
	PublicKey  string   `json:"publicKey"`
	Endpoint   string   `json:"endpoint"`
	AllowedIPs []string `json:"allowedIPs"`
	DNS        []string `json:"dns"`
	DNSDomains []string `json:"dnsDomains"`
	Keepalive  uint32   `json:"keepalive"`
	// Place is the private network it leads to, empty for none: its
	// destinations, names and uses are then those of the network.
	Place string `json:"place"`
	Uses  []Use  `json:"uses"`
	// IKEv2 is set for a connection of IPsec/IKEv2 instead of WireGuard:
	// the identity of its server and the account of the person, without its
	// password, which never comes back.
	IKEv2 *IKEv2 `json:"ikev2,omitempty"`
}

// IKEv2 is what the interface knows of a connection of IPsec/IKEv2.
type IKEv2 struct {
	ServerID string `json:"serverId"`
	Identity string `json:"identity"`
	// CA is the certificate of the authority of the server, in PEM, for the
	// private network of the computer made of this one (UseForComputer).
	CA string `json:"-"`
	// Algorithms are those it keeps to, nil for those of the VPN VM.
	Algorithms *ikealgo.Algorithms `json:"algorithms,omitempty"`
}

// algorithmsOf is what the interface knows of the algorithms a.
func algorithmsOf(a *agentv1.IkeAlgorithms) *ikealgo.Algorithms {
	known := ikealgo.Algorithms{IKE: a.GetIke(), ESP: a.GetEsp(), Signatures: a.GetSignatures()}
	if known.Empty() {
		return nil
	}
	return &known
}

// Place is a private network (ARCHITECTURE.md 9, « Réseaux privés et accès
// à distance »): its destinations, the page that recognizes it, and who
// reaches it, by its remote connection (Via) or directly on site.
type Place struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	AllowedIPs []string `json:"allowedIPs"`
	DNS        []string `json:"dns"`
	DNSDomains []string `json:"dnsDomains"`
	ProbeURL   string   `json:"probeURL"`
	ProbeText  string   `json:"probeText"`
	// ProbeSigner is the key that signs the answers of the page, for
	// experts; ProbeFingerprint, the key of the certificate of the page.
	ProbeSigner      string `json:"probeSigner"`
	ProbeFingerprint string `json:"probeFingerprint"`
	// Learned: osixia-atoll-agent learned the key of the server of the page through
	// its remote connection.
	Learned bool   `json:"learned"`
	OnSite  bool   `json:"onSite"`
	Via     string `json:"via"`
	Uses    []Use  `json:"uses"`
	// Policy is the key of the private network of the organisation it is,
	// which neither changes nor goes here; PolicyPublicKey, the key of this
	// computer to give the administrator, and PolicyPending, that it waits
	// for the address of this computer in the tunnel, or, PolicyLogin, for
	// the account of the person (IKEv2), PolicyIdentity being the one given;
	// its password never comes back.
	Policy          string `json:"policy"`
	PolicyPublicKey string `json:"policyPublicKey"`
	PolicyPending   bool   `json:"policyPending"`
	PolicyLogin     bool   `json:"policyLogin"`
	PolicyIdentity  string `json:"policyIdentity"`
	// PolicyCertificate: it waits for the certificate of this computer
	// (IKEv2 by computer), whose request osixia-atoll-agent writes on a key;
	// PolicyCertificateUntil, until when the one given holds, in Unix
	// seconds, 0 before.
	PolicyCertificate      bool  `json:"policyCertificate"`
	PolicyCertificateUntil int64 `json:"policyCertificateUntil"`
}

// Input's private fields are only submitted, never returned in snapshots.
type Input struct {
	Config
	PrivateKey   string `json:"privateKey"`
	PresharedKey string `json:"presharedKey"`
	// USBFile is a WireGuard configuration on a key, which the agent reads
	// itself: its keys never reach the interface; with IKEv2, the
	// certificate of its server.
	USBFile *USBFile `json:"usbFile"`
	// IKEv2Password is the password of the account of an IKEv2 connection,
	// empty to keep the one osixia-atoll-agent has.
	IKEv2Password string `json:"ikev2Password"`
	// NewPlace, with no Place, makes a private network of this name from its
	// destinations, names and uses, to which it leads.
	NewPlace string `json:"newPlace"`
	// Network is the private network saved with it, both or neither.
	Network *Place `json:"network"`
}
type Use struct {
	Environment string `json:"environment"`
	Required    bool   `json:"required"`
	On          bool   `json:"on"`
}
type State struct {
	Available  bool     `json:"available"`
	Error      string   `json:"error"`
	CanManage  bool     `json:"canManage"`
	CanAssign  bool     `json:"canAssign"`
	CanConnect bool     `json:"canConnect"`
	Configs    []Config `json:"configs"`
	Places     []Place  `json:"places"`
	// LocalNetwork are the environments that reach the local network.
	LocalNetwork []string `json:"localNetwork"`
	// LocalNetworkClosed: none reaches it for now, the network of the
	// computer being none, unknown or too large.
	LocalNetworkClosed bool `json:"localNetworkClosed"`
	// NoNetwork are the islets whose network is cut, by the person or by
	// the policy.
	NoNetwork []string `json:"noNetwork"`
	// SettingsUnread: the settings of the network of the person have not
	// read for a while, their islets cut for it.
	SettingsUnread bool `json:"settingsUnread"`
	// TunnelsOnly are the environments that go nowhere outside their
	// connections.
	TunnelsOnly []string `json:"tunnelsOnly"`
	// HostNetwork: the computer itself may use the connections, as the
	// environment HostEnvironment (ARCHITECTURE.md 11.6.3).
	HostNetwork bool `json:"hostNetwork"`
	// MediaChoice: the environments may be kept from the network while the
	// computer is connected by cable (NoWired) or by Wi-Fi (NoWifi); Medium
	// is how it is connected, "wired" or "wifi", empty while it is not.
	MediaChoice bool     `json:"mediaChoice"`
	NoWired     []string `json:"noWired"`
	NoWifi      []string `json:"noWifi"`
	Medium      string   `json:"medium"`
	// PresenceChoice: a connection may work directly at the office.
	PresenceChoice bool `json:"presenceChoice"`
	// Computer is the private network of the computer itself, from its
	// configuration (ARCHITECTURE.md 9, « Réseau privé de l’ordinateur »);
	// nil without one.
	Computer *ComputerNetwork `json:"computer,omitempty"`
	// NetworkCertificate is the certificate of this computer for the
	// enterprise networks, shown apart from the private networks; nil while
	// no network asks for it and it has no key.
	NetworkCertificate *NetworkCertificate `json:"-"`
}

// ComputerVPNID names the private network of the computer among the
// tunnels and in the requests about its certificate (agent/internal/vpn):
// its own, never one of the person.
const ComputerVPNID = "000000000000"

// ComputerNetwork is the private network of the computer: its server, the
// public key of the computer to register there, its address in the tunnel,
// empty while it waits, or its certificate, its destinations and its state.
// ID is that of its tunnel (ComputerVPNID).
type ComputerNetwork struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Endpoint   string   `json:"endpoint"`
	PeerKey    string   `json:"peerKey"`
	PublicKey  string   `json:"publicKey"`
	Addresses  []string `json:"addresses"`
	AllowedIPs []string `json:"allowedIPs"`
	Link       string   `json:"link"`
	Failure    string   `json:"failure"`
	// Certificate, of IPsec/IKEv2, instead of a public key and an address.
	Certificate *ComputerCertificate `json:"certificate,omitempty"`
}

// ComputerCertificate is that of the private network of the computer: the
// identity of its server; the request for the key of this computer, public,
// to give the administrator, empty while the key waits; until when the one
// given holds, in Unix seconds, 0 while it waits for it.
type ComputerCertificate struct {
	ServerID string `json:"serverId"`
	Request  string `json:"request"`
	Until    int64  `json:"until"`
	// Algorithms are those its connection keeps to.
	Algorithms *ikealgo.Algorithms `json:"algorithms,omitempty"`
}

type Client struct {
	IPC interface {
		Call(context.Context, *agentv1.Request) (*agentv1.Response, error)
	}
	// documents are the policy that applies and the configurations of the
	// computer and of its organisation, read from osixia-atoll-agent (policy.go) at
	// the revision policyRead; policyRevision is that of the last response.
	documents      Documents
	policyKnown    bool
	policyRevision string
	policyRead     string
	// deviceRules are the rules for the devices of the last response, nil
	// from an agent without them.
	deviceRules *agentv1.DeviceRules
	// archipelagos are those the agent keeps (archipelagos.go), nil before.
	archipelagos *agentv1.Archipelagos

	callMu  sync.Mutex
	mu      sync.Mutex
	state   State
	tunnels []settings.Tunnel
	taps    map[string]string
	// usbVM is the USB system VM, nil without one.
	usbVM *agentv1.UsbVm
	// networkVM is the state of the cards of the network system VM, nil
	// while the host keeps them.
	networkVM *agentv1.NetworkVm
	hostWifi  []*agentv1.HostWifi
	// bluetoothVM is the Bluetooth of the Bluetooth system VM, nil while
	// the host keeps BlueZ.
	bluetoothVM *agentv1.BluetoothVm
	// health is the state of the system VMs of the last response
	// (health.go).
	health []Health
	portal settings.PortalCheck
	// portalRefused: the policy keeps the page of a captive portal from
	// opening, osixia-atoll-agent closing the network of its VM.
	portalRefused  bool
	captureChoice  bool
	captureAllowed []string
	deviceAccess   *agentv1.DeviceAccess
	// fileSending and fileSends are the rules and the sends between islets
	// (ARCHITECTURE.md 11.7); fileSending is nil for an agent without them.
	fileSending      *agentv1.FileSending
	clipboardSending *agentv1.FileSending
	fileSends        []*agentv1.FileSendState
	// running are the environments whose VM runs, told to the agent
	// (SetRunning); runningSent, once it knows them, told again after it
	// started anew.
	running     []string
	started     []string
	runningWant bool
	runningSent bool
	// sessionWant: this interface runs the Osixia Atoll session, claimed once
	// (sessionSent), and again after the agent did not answer, as when it
	// started anew and forgot it.
	sessionWant bool
	sessionSent bool
	// sessionKnown: the last answer of osixia-atoll-agent counted a session; false
	// again, it restarted and forgot it, the session is claimed again.
	sessionKnown bool
	// admin is the administrator mode, as the last response said.
	admin *agentv1.AdminState
	// persons are the people of the computer, person the one open
	// (ARCHITECTURE.md 2.1).
	persons []Person
	person  string
	// retained are the keyboards and mice the person open retained.
	retained []*agentv1.RetainedInput
	vault    *agentv1.VaultState
	// stationLock is the lock of the computer, as the last response said.
	stationLock  *agentv1.StationLock
	lockInstance uint64
	// organizationExport is how far the copy of the export folder of an
	// organization file is, as the last response said, -1 without.
	organizationExport int
	// battery is the battery as osixia-atoll-agent watches it, likewise.
	battery *agentv1.BatteryGuard
	// startOffAt is the last minute of the start screen left alone, likewise.
	startOffAt int64
	// enrollment is where the enrollment by a key is, likewise; nil
	// without.
	enrollment *agentv1.Enrollment
	// distributionUndeclared: in an added session, the distribution of the
	// Linux is not one this version of Atoll declares, likewise.
	distributionUndeclared bool
	// journalKeyWaiting: the verification key of the secure journal waits
	// to be shown to the administrator.
	journalKeyWaiting bool
	// mdmLink: the exchanges with the MDM, managed once there is one
	// (ARCHITECTURE.md 7.3).
	mdmLink MDMLink
	managed bool
	// assistance: the request for assistance of the person open.
	assistance Assistance
	// isletInstances are the names the policy designates the islets of the
	// person by, by identifier, as osixia-atoll-agent keeps them.
	isletInstances map[string]string
	// answering are the islets of the person whose system answered once,
	// silent those of them that run without answering (ARCHITECTURE.md 11.1).
	answering, silent []string
	// networkless and usbFailures are what the open islets could not be
	// given (IsletFailures).
	networkless []string
	usbFailures []IsletUSBFailure
	// erase is the erasing of the computer (ComputerErase), nil out of our
	// ISO.
	erase *ComputerErase
	// room is the room left on the computer (StorageRoom).
	room StorageRoom
	// restart is the delay to restart in for an update of the system ready.
	restart SystemRestart
	// source is the server of the organisation its updates come from.
	source string
	// isletWithdrawals and isletsByPolicy are the islets the policy has
	// erased and those it brought (withdrawals.go).
	isletWithdrawals []IsletWithdrawal
	isletsByPolicy   []string
	// isletPrevious are the former versions of islets kept by renewals.
	isletPrevious []IsletPrevious
	// The next search comes with the watch as well as the update plan.
	nextSearchUnix int64
	searchChanged  chan struct{}
	// catalogs are the catalogs trusted beside that of Osixia, as the last
	// response said.
	catalogs []TrustedCatalog
	// holdings tell who holds each function, the computer or its system VM
	// (ARCHITECTURE.md 11.6.5), as the last response said.
	holdings []*agentv1.Holding
	// installation is how Osixia Atoll is installed, and input the keyboard
	// and the mouse the computer keeps on our ISO, as the last response said
	// (input.go).
	installation agentv1.Installation
	input        *agentv1.InputSettings
	// firmware are the protections of the firmware osixia-atoll-agent read at
	// its start, the last it said (firmware.go).
	firmware *agentv1.FirmwareProtections
	// instance and revision are those of the last response kept.
	instance, revision uint64
	// OnCapture receives each decision of the agent for the microphone,
	// the lock of the client held: it must not call the client.
	OnCapture func(choice bool, allowed []string)
	// OnManagedIslets is told, the lock of the client held, at each lifecycle
	// event of an islet piloted by the agent: it must not call the client.
	OnManagedIslets func()
	// managedEvents is the count of those events the agent told last.
	managedEvents uint64
	// OnRequiredRetry runs outside the client lock, once per request
	// from the agent to retry installing missing islets.
	OnRequiredRetry func()
	// OnIsletWithdrawals runs outside the client lock when what the agent
	// says of the islets the policy has erased changes.
	OnIsletWithdrawals func()
	requiredRetry      uint64
	// OnAgentRestarted runs outside the client lock when another
	// instance of the agent answers: what it kept in memory went with
	// the former one.
	OnAgentRestarted func()
	OnPortalProbe    func()
	OnSystemProgress func()
	progress         SystemProgress
	portalProbe      uint64
	// OnManagedMemoryKill runs under the client lock and must not call it.
	OnManagedMemoryKill func(string)
	managedMemoryKills  map[string]uint64
}

// decided gives the decision of the microphone. The caller holds c.mu.
func (c *Client) decided() {
	if c.OnCapture != nil {
		c.OnCapture(c.captureChoice, slices.Clone(c.captureAllowed))
	}
}

func (c *Client) call(ctx context.Context, r *agentv1.Request) error {
	_, err := c.exchange(ctx, r)
	return err
}

// exchange sends r and publishes the state of the response, which it
// returns, nil when the agent is unavailable.
func (c *Client) exchange(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	// The actions of the person go one at a time; a watch waits beside them.
	c.callMu.Lock()
	defer c.callMu.Unlock()
	return c.request(ctx, r)
}

// A watch and an action can straddle a restart. A late reply from the
// former agent must not undo the new agent's lock.
func (c *Client) request(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	// Never sent, it says nothing of the agent, which stays available.
	if len(r.IsletCatalogs) > 0 && !fits(r) {
		return nil, errCatalogTooLarge
	}
	c.mu.Lock()
	instance := c.instance
	c.mu.Unlock()
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	response, err := ipc.Call(ctx, r)
	return c.publish(instance, response, err)
}

// publish keeps the state a response gives, unless another one, made
// later by the agent, was already kept: a watch answered just before an
// action does not undo it. Without response, the agent is unavailable and
// the microphone closes.
func (c *Client) publish(sentTo uint64, response *agentv1.Response, err error) (*agentv1.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wasInstance := c.instance
	if response != nil && sentTo != wasInstance && response.Instance != wasInstance {
		return response, err
	}
	if response == nil {
		c.state.Available = false
		c.progress = SystemProgress{}
		c.sessionSent = false
		c.state.Error = err.Error()
		c.captureChoice, c.captureAllowed = false, nil
		c.decided()
		return nil, err
	}
	if response.Instance != 0 && response.Instance == c.instance && response.Revision < c.revision {
		return response, err
	}
	c.instance, c.revision = response.Instance, response.Revision
	if wasInstance != response.Instance {
		c.requiredRetry = 0
		c.portalProbe = 0
	}
	c.requiredRetry = max(c.requiredRetry, response.RequiredIsletsRetry)
	c.portalProbe = max(c.portalProbe, response.PortalProbe)
	c.progress = SystemProgress{ReadBytes: response.SystemReadBytes, KeyBytes: response.SystemKeyBytes}
	if next := response.GetIsletUpdatePlan().GetNextSearchUnix(); next > 0 && next != c.nextSearchUnix {
		c.nextSearchUnix = next
		if c.searchChanged != nil {
			close(c.searchChanged)
			c.searchChanged = nil
		}
	}
	c.state = State{Available: true, CanManage: response.CanManage, CanAssign: response.CanAssign, CanConnect: response.CanConnect, Configs: []Config{}, Places: []Place{}, LocalNetwork: append([]string{}, response.LocalNetwork...), NoNetwork: append([]string{}, response.NoNetwork...), TunnelsOnly: append([]string{}, response.TunnelsOnly...), HostNetwork: response.HostNetwork,
		LocalNetworkClosed: response.LocalNetworkClosed, SettingsUnread: response.NetworkSettingsUnread,
		MediaChoice: response.MediaChoice, NoWired: append([]string{}, response.NoWired...), NoWifi: append([]string{}, response.NoWifi...), Medium: response.Medium, PresenceChoice: response.PresenceChoice}
	c.tunnels = []settings.Tunnel{}
	if !response.RunningKnown {
		c.runningSent = false
	}
	if c.sessionKnown && !response.SessionKnown {
		c.sessionSent = false
	}
	c.sessionKnown = response.SessionKnown
	c.policyRevision = response.PolicyRevision
	c.deviceRules = nil
	if response.DeviceRules != nil {
		c.deviceRules = proto.Clone(response.DeviceRules).(*agentv1.DeviceRules)
	}
	c.archipelagos = nil
	if response.Archipelagos != nil {
		c.archipelagos = proto.Clone(response.Archipelagos).(*agentv1.Archipelagos)
	}
	c.taps = response.EnvironmentTaps
	if response.ManagedIsletEvents != c.managedEvents {
		c.managedEvents = response.ManagedIsletEvents
		if c.OnManagedIslets != nil {
			c.OnManagedIslets()
		}
	}
	if wasInstance != response.Instance || c.person != response.Person {
		c.managedMemoryKills = nil
	}
	if c.OnManagedMemoryKill != nil {
		for id, count := range response.ManagedIsletMemoryKills {
			if count > c.managedMemoryKills[id] {
				c.OnManagedMemoryKill(id)
			}
		}
	}
	c.managedMemoryKills = response.ManagedIsletMemoryKills
	if response.Admin != nil {
		c.admin = proto.Clone(response.Admin).(*agentv1.AdminState)
	}
	c.persons, c.person = c.persons[:0:0], response.Person
	c.retained = c.retained[:0:0]
	for _, r := range response.RetainedInputs {
		c.retained = append(c.retained, proto.Clone(r).(*agentv1.RetainedInput))
	}
	for _, e := range response.Persons {
		c.persons = append(c.persons, Person{ID: e.Id, Name: e.Name, Admitted: e.Admitted, ImportPending: e.ImportPending, AccountName: e.AccountName, AccountGone: e.AccountGone})
	}
	if response.Vault != nil {
		c.vault = proto.Clone(response.Vault).(*agentv1.VaultState)
	}
	// A refused request can omit the lock. Only an explicit, current
	// state can release the screen and resume the islets.
	if l := response.StationLock; l != nil {
		_, known := lockPhases[l.Phase]
		if (known || l.Phase == agentv1.StationLock_PHASE_UNSPECIFIED) &&
			(c.stationLock == nil || c.lockInstance != response.Instance || l.Revision >= c.stationLock.Revision) {
			c.stationLock = proto.Clone(l).(*agentv1.StationLock)
			c.lockInstance = response.Instance
		}
	}
	c.organizationExport = -1
	if e := response.OrganizationExport; e != nil && e.Percent <= 100 {
		c.organizationExport = int(e.Percent)
	}
	c.isletInstances = map[string]string{}
	for id, instance := range response.IsletInstances {
		if len(c.isletInstances) < 64 && validIslet.MatchString(id) && policy.InstanceKey.MatchString(instance) {
			c.isletInstances[id] = instance
		}
	}
	c.takeWithdrawals(response)
	c.startOffAt = response.StartOffAt
	c.enrollment = nil
	if response.Enrollment != nil {
		c.enrollment = proto.Clone(response.Enrollment).(*agentv1.Enrollment)
	}
	c.distributionUndeclared = response.DistributionUndeclared
	c.journalKeyWaiting = response.JournalKeyWaiting
	c.mdmLink, c.managed = mdmLink(response.MdmLink)
	c.assistance = assistance(response.Assistance)
	c.battery = nil
	if response.Battery != nil {
		c.battery = proto.Clone(response.Battery).(*agentv1.BatteryGuard)
	}
	c.health = healthOf(response.Diagnostics)
	c.answering, c.silent = isletAnswers(response.AnsweringIslets, response.SilentIslets)
	c.networkless, c.usbFailures = isletFailures(response.NetworklessIslets, response.IsletUsbFailures)
	c.room = storageRoom(response.StorageRoom)
	c.erase = computerErase(response.ComputerErase)
	c.restart, c.source = systemRestart(response.SystemInstall), response.SystemSource
	c.holdings = c.holdings[:0:0]
	for _, h := range response.Holdings {
		c.holdings = append(c.holdings, proto.Clone(h).(*agentv1.Holding))
	}
	c.catalogs = c.catalogs[:0:0]
	for _, t := range response.Catalogs {
		if len(t.Key) == ed25519.PublicKeySize {
			c.catalogs = append(c.catalogs, TrustedCatalog{URL: t.Url, Publisher: t.Publisher, Name: t.Name, Key: slices.Clone(t.Key), ServerPin: t.ServerPin, Builtin: t.Builtin, Given: t.Given})
		}
	}
	c.installation = response.Installation
	c.input = response.Input
	if response.Firmware != nil {
		c.firmware = proto.Clone(response.Firmware).(*agentv1.FirmwareProtections)
	}
	c.usbVM = response.UsbVm
	c.networkVM = response.NetworkVm
	c.hostWifi = response.HostWifi
	c.bluetoothVM = response.BluetoothVm
	c.portal = settings.PortalCheck{URL: response.PortalUrl, Answer: response.PortalAnswer}
	c.portalRefused = response.PortalRefused
	c.captureChoice, c.captureAllowed = response.CaptureChoice, slices.Clone(response.CaptureAllowed)
	c.decided()
	if response.DeviceAccess == nil {
		c.deviceAccess = nil
	} else {
		c.deviceAccess = proto.Clone(response.DeviceAccess).(*agentv1.DeviceAccess)
	}
	c.fileSending, c.fileSends = nil, nil
	c.clipboardSending = nil
	if response.ClipboardSending != nil {
		c.clipboardSending = proto.Clone(response.ClipboardSending).(*agentv1.FileSending)
	}
	if response.FileSending != nil {
		c.fileSending = proto.Clone(response.FileSending).(*agentv1.FileSending)
	}
	for _, s := range response.FileSends {
		c.fileSends = append(c.fileSends, proto.Clone(s).(*agentv1.FileSendState))
	}
	uses := func(in []*agentv1.Use) ([]Use, []settings.Use) {
		out, tunnel := []Use{}, []settings.Use{}
		for _, u := range in {
			out = append(out, Use{u.Environment, u.Required, u.On})
			tunnel = append(tunnel, settings.Use{Environment: u.Environment, Required: u.Required, On: u.On})
		}
		return out, tunnel
	}
	names := map[string]string{}
	for _, v := range response.Vpns {
		own, tunnel := uses(v.Uses)
		names[v.Id] = settings.DisplayName(v.Name, "")
		c.state.Configs = append(c.state.Configs, Config{ID: v.Id, Name: settings.DisplayName(v.Name, ""), Addresses: v.Addresses, PublicKey: v.PublicKey, PeerKey: v.PeerKey, Endpoint: v.Endpoint, AllowedIPs: v.AllowedIps, DNS: v.Dns, DNSDomains: v.DnsDomains, Keepalive: v.Keepalive, Place: v.Place, Uses: own, IKEv2: ikev2Of(v)})
		// A connection that leads to a private network is its path, not a
		// network of its own for the environments.
		if v.Place == "" {
			c.tunnels = append(c.tunnels, settings.Tunnel{ID: v.Id, Name: settings.DisplayName(v.Name, ""), Link: v.Link, Failure: v.Failure, Probe: v.Probe, Idle: v.Idle, Uses: tunnel})
		}
	}
	// That of the computer is its own: a state, never a connection of the
	// person; its tunnel counts for the computer.
	if v := response.ComputerVpn; v != nil {
		c.state.Computer = &ComputerNetwork{ID: ComputerVPNID, Name: settings.DisplayName(v.Name, ""), Endpoint: v.Endpoint, PeerKey: v.PeerKey, PublicKey: v.PublicKey,
			Addresses: append([]string{}, v.Addresses...), AllowedIPs: append([]string{}, v.AllowedIps...), Link: v.Link, Failure: v.Failure}
		if i := v.Ikev2; i != nil {
			c.state.Computer.Certificate = &ComputerCertificate{ServerID: i.ServerId, Request: i.CertificateRequest, Until: i.CertificateUntil, Algorithms: algorithmsOf(i.Algorithms)}
		}
		_, tunnel := uses(v.Uses)
		c.tunnels = append(c.tunnels, settings.Tunnel{ID: ComputerVPNID, Name: settings.DisplayName(v.Name, ""), Link: v.Link, Failure: v.Failure, Idle: v.Idle, Uses: tunnel})
	}
	c.state.NetworkCertificate = networkCertificateOf(response.NetworkCertificate)
	for _, p := range response.Places {
		own, tunnel := uses(p.Uses)
		c.state.Places = append(c.state.Places, Place{ID: p.Id, Name: settings.DisplayName(p.Name, ""), AllowedIPs: p.AllowedIps, DNS: p.Dns, DNSDomains: p.DnsDomains, ProbeURL: p.ProbeUrl, ProbeText: p.ProbeText, ProbeSigner: p.ProbeSigner, ProbeFingerprint: p.ProbeFingerprint, Learned: p.ProbeKey != "", OnSite: p.OnSite, Via: p.Via, Uses: own, Policy: p.Policy, PolicyPublicKey: p.PolicyPublicKey, PolicyPending: p.PolicyPending, PolicyLogin: p.PolicyLogin, PolicyIdentity: p.PolicyIdentity, PolicyCertificate: p.PolicyCertificateRequest != "", PolicyCertificateUntil: p.PolicyCertificateUntil})
		if p.Via != "" || p.OnSite {
			link := p.Link
			if link == "" {
				link = "off"
			}
			c.tunnels = append(c.tunnels, settings.Tunnel{ID: p.Id, Name: settings.DisplayName(p.Name, ""), Link: link, Failure: p.Failure, Probe: p.Probe, Probed: p.ProbeUrl != "" && p.Via != "", Office: p.Via == "", Via: names[p.Via], Idle: p.Idle, Waits: waits(p), Uses: tunnel})
		}
	}
	return response, err
}

// waits is what the private network p of the organisation waits for, empty
// when nothing keeps it down (settings.Tunnel.Waits).
func waits(p *agentv1.Place) string {
	switch {
	case !p.PolicyPending:
		return ""
	case p.PolicyLogin:
		return settings.WaitsAccount
	}
	return settings.WaitsEnrolment
}

// observed keeps only the fields used for change detection. publish replaces
// these values and their backing arrays on each response. They stay private
// to the client: callers still get independent copies from the accessors.
type observed struct {
	instance, revision uint64
	requiredRetry      uint64
	portalProbe        uint64
	progress           SystemProgress
	state              State
	tunnels            []settings.Tunnel
	usb                *agentv1.UsbVm
	bluetooth          *agentv1.BluetoothVm
	network            *agentv1.NetworkVm
	access             *agentv1.DeviceAccess
	rules              *agentv1.DeviceRules
	holdings           []*agentv1.Holding
	health             []Health
	answering, silent  []string
	networkless        []string
	usbFailures        []IsletUSBFailure
	room               StorageRoom
	restart            SystemRestart
	source             string
	installation       agentv1.Installation
	files, clipboard   *agentv1.FileSending
	sends              []*agentv1.FileSendState
	lock               *agentv1.StationLock
	lockInstance       uint64
	battery            *agentv1.BatteryGuard
	input              *agentv1.InputSettings
	withdrawals        []IsletWithdrawal
	byPolicy           []string
	journalKey         bool
	mdmLink            MDMLink
	managed            bool
	assistance         Assistance
}

func (c *Client) observe() observed {
	c.mu.Lock()
	defer c.mu.Unlock()
	return observed{
		requiredRetry: c.requiredRetry,
		portalProbe:   c.portalProbe,
		progress:      c.progress,
		instance:      c.instance, revision: c.revision, state: c.state, tunnels: c.tunnels,
		usb: c.usbVM, bluetooth: c.bluetoothVM, network: c.networkVM,
		access: c.deviceAccess, rules: c.deviceRules, holdings: c.holdings, health: c.health, answering: c.answering, silent: c.silent, networkless: c.networkless, usbFailures: c.usbFailures, room: c.room, restart: c.restart, source: c.source, installation: c.installation,
		files: c.fileSending, clipboard: c.clipboardSending, sends: c.fileSends,
		lock: c.stationLock, lockInstance: c.lockInstance, battery: c.battery, input: c.input,
		withdrawals: c.isletWithdrawals, byPolicy: c.isletsByPolicy, journalKey: c.journalKeyWaiting,
		mdmLink: c.mdmLink, managed: c.managed, assistance: c.assistance,
	}
}

// The device inventory and audio bridges need not be refreshed for a
// transfer or network update. Always reconcile on loss or reconnection.
func (o *observed) changes(next *observed, policyChanged bool) (notify, devices bool) {
	devices = policyChanged || o.instance != next.instance || o.state.Available != next.state.Available ||
		o.installation != next.installation || !proto.Equal(o.usb, next.usb) || !proto.Equal(o.bluetooth, next.bluetooth) ||
		!proto.Equal(o.access, next.access) || !proto.Equal(o.rules, next.rules) ||
		!slices.EqualFunc(o.holdings, next.holdings, func(a, b *agentv1.Holding) bool { return proto.Equal(a, b) })
	notify = devices || o.journalKey != next.journalKey || o.mdmLink != next.mdmLink || o.managed != next.managed || o.assistance != next.assistance || o.lockInstance != next.lockInstance || !proto.Equal(o.lock, next.lock) || !proto.Equal(o.battery, next.battery) || !proto.Equal(o.input, next.input) ||
		!proto.Equal(o.network, next.network) || !reflect.DeepEqual(o.state, next.state) || !reflect.DeepEqual(o.tunnels, next.tunnels) || !slices.Equal(o.health, next.health) || !slices.Equal(o.byPolicy, next.byPolicy) ||
		!slices.Equal(o.answering, next.answering) || !slices.Equal(o.silent, next.silent) ||
		!slices.Equal(o.networkless, next.networkless) || !slices.Equal(o.usbFailures, next.usbFailures) || !o.room.equal(next.room) || o.restart != next.restart || o.source != next.source ||
		!proto.Equal(o.files, next.files) || !proto.Equal(o.clipboard, next.clipboard) ||
		!slices.EqualFunc(o.sends, next.sends, func(a, b *agentv1.FileSendState) bool { return proto.Equal(a, b) })
	return notify, devices
}

func (c *Client) follow(ctx context.Context, previous *observed) (bool, bool, error) {
	c.mu.Lock()
	resend := c.runningWant && !c.runningSent
	var running, started []string
	if resend {
		running, started = slices.Clone(c.running), slices.Clone(c.started)
	}
	claim := c.sessionWant && !c.sessionSent
	c.mu.Unlock()
	if claim {
		c.claimSession(ctx)
	}
	var err error
	if resend {
		err = c.SetRunning(ctx, running, started)
	} else {
		err = c.watchAfter(ctx, previous.instance, previous.revision)
	}
	policyChanged := c.followPolicy(ctx)
	next := c.observe()
	if previous.instance != 0 && next.instance != 0 && previous.instance != next.instance && c.OnAgentRestarted != nil {
		c.OnAgentRestarted()
	}
	if next.requiredRetry != 0 && (previous.instance != next.instance || previous.requiredRetry != next.requiredRetry) && c.OnRequiredRetry != nil {
		c.OnRequiredRetry()
	}
	if next.portalProbe != 0 && (previous.instance != next.instance || previous.portalProbe != next.portalProbe) && c.OnPortalProbe != nil {
		c.OnPortalProbe()
	}
	if previous.progress != next.progress && c.OnSystemProgress != nil {
		c.OnSystemProgress()
	}
	if !slices.Equal(previous.withdrawals, next.withdrawals) && c.OnIsletWithdrawals != nil {
		c.OnIsletWithdrawals()
	}
	notify, devices := previous.changes(&next, policyChanged)
	*previous = next
	return notify, devices, err
}

// Run follows the state of the agent until ctx ends: it waits for its next
// change (ACTION_WATCH), which the agent tells at once, a digit typed on a
// keyboard that waits as a tunnel that comes up, or after a few seconds
// without one. No polling: unavailable, it tries again after a pause.
// Watch from the last observation delivered to the interface. An action
// may have published a newer response during the pause between watches.
func (c *Client) Run(ctx context.Context, changed func(devices bool)) {
	var previous observed
	first := true
	for {
		notify, devices, err := c.follow(ctx, &previous)
		if first || notify {
			changed(first || devices)
			first = false
		}
		// A burst of changes, as the progress of a send, is read at most
		// ten times a second; an agent that does not answer, every 2 s.
		pause := watchPause
		if err != nil && !c.available() {
			pause = retryPause
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (c *Client) Snapshot() (State, []settings.Tunnel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state := c.state
	state.Configs = slices.Clone(state.Configs)
	for i := range state.Configs {
		v := &state.Configs[i]
		v.Addresses = slices.Clone(v.Addresses)
		v.AllowedIPs = slices.Clone(v.AllowedIPs)
		v.DNS = slices.Clone(v.DNS)
		v.DNSDomains = slices.Clone(v.DNSDomains)
		v.Uses = slices.Clone(v.Uses)
	}
	state.Places = slices.Clone(state.Places)
	for i := range state.Places {
		p := &state.Places[i]
		p.AllowedIPs, p.DNS, p.DNSDomains, p.Uses = slices.Clone(p.AllowedIPs), slices.Clone(p.DNS), slices.Clone(p.DNSDomains), slices.Clone(p.Uses)
	}
	if state.Computer != nil {
		computer := *state.Computer
		computer.Addresses, computer.AllowedIPs = slices.Clone(computer.Addresses), slices.Clone(computer.AllowedIPs)
		if computer.Certificate != nil {
			certificate := *computer.Certificate
			computer.Certificate = &certificate
		}
		state.Computer = &computer
	}
	tunnels := append([]settings.Tunnel{}, c.tunnels...)
	for i := range tunnels {
		tunnels[i].Uses = slices.Clone(tunnels[i].Uses)
	}
	return state, tunnels
}

// USBVM returns a copy of the state of the USB system VM, nil without one or
// while the agent is unavailable.
func (c *Client) USBVM() *agentv1.UsbVm {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || c.usbVM == nil {
		return nil
	}
	return proto.Clone(c.usbVM).(*agentv1.UsbVm)
}

// Enrollment is where the enrollment by a key of a new computer is, as
// the last response said (ARCHITECTURE.md 6.0): a key read without the
// start window asking changes it. A copy; nil without, and while the agent
// is away.
func (c *Client) Enrollment() *agentv1.Enrollment {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || c.enrollment == nil {
		return nil
	}
	return proto.Clone(c.enrollment).(*agentv1.Enrollment)
}

func (c *Client) SetPortalPages(ctx context.Context, enabled bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_PORTAL_PAGES, Enabled: enabled})
}

// CheckPortal asks the agent to repeat the test where the cards are.
func (c *Client) CheckPortal(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PORTAL_CHECK})
}

// PortalRefused tells whether the agent keeps the page of a captive portal
// from opening, by the policy.
func (c *Client) PortalRefused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Available && c.portalRefused
}

func (c *Client) PortalCheck() (settings.PortalCheck, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return settings.PortalCheck{}, false
	}
	return c.portal, true
}

// Environments are those osixia-atoll-agent serves the person open, by their link
// in its last response (ARCHITECTURE.md 2.1), and whether it answered.
func (c *Client) Environments() ([]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || c.taps == nil {
		return nil, false
	}
	return slices.Collect(maps.Keys(c.taps)), true
}

func (c *Client) Tap(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return ""
	}
	return c.taps[id]
}

func (c *Client) CaptureAllowed(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Available && c.captureChoice && slices.Contains(c.captureAllowed, id)
}
func (c *Client) SetCapture(ctx context.Context, id string, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_CAPTURE, Environment: id, Enabled: on})
}

// Save saves a connection, and returns what the agent left out of it, for
// the person: the commands of an imported configuration.
func (c *Client) Save(ctx context.Context, in Input) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, UsbFile: in.USBFile.agent(), Vpn: &agentv1.Vpn{Id: in.ID, Name: in.Name, Addresses: in.Addresses, PrivateKey: in.PrivateKey, PeerKey: in.PeerKey, PresharedKey: in.PresharedKey, Endpoint: in.Endpoint, AllowedIps: in.AllowedIPs, Dns: in.DNS, DnsDomains: in.DNSDomains, Keepalive: in.Keepalive, Place: in.Place, Ikev2: in.ikev2()}, NewPlace: in.NewPlace, Place: in.Network.agent()})
	if err != nil {
		return "", err
	}
	return response.Warning, nil
}

// ikev2 gives the agent the IKEv2 settings of in, nil for WireGuard.
func (in Input) ikev2() *agentv1.Ikev2 {
	if in.IKEv2 == nil {
		return nil
	}
	v := &agentv1.Ikev2{ServerId: in.IKEv2.ServerID, Identity: in.IKEv2.Identity, Password: in.IKEv2Password}
	if a := in.IKEv2.Algorithms; a != nil {
		v.Algorithms = &agentv1.IkeAlgorithms{Ike: a.IKE, Esp: a.ESP, Signatures: a.Signatures}
	}
	return v
}

func (c *Client) Delete(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DELETE, Id: id})
}

// SavePlace saves a private network, new without identifier.
func (c *Client) SavePlace(ctx context.Context, p Place) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: p.agent()})
}

// DeletePlace deletes a private network, which detaches its remote
// connection.
func (c *Client) DeletePlace(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DELETE_PLACE, Id: id})
}
func (c *Client) SetUses(ctx context.Context, id string, uses []Use) error {
	r := &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id}
	for _, u := range uses {
		r.Uses = append(r.Uses, &agentv1.Use{Environment: u.Environment, Required: u.Required, On: u.On})
	}
	return c.call(ctx, r)
}

// SetEnabled turns the use of the connection id by environment on or off.
func (c *Client) SetEnabled(ctx context.Context, id, environment string, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ENABLED, Id: id, Environment: environment, Enabled: on})
}

// SetTunnelsOnly keeps the environment from going anywhere outside its
// connections (on), or lets it go directly to the Internet beside them.
func (c *Client) SetTunnelsOnly(ctx context.Context, environment string, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: environment, Enabled: on})
}
func (c *Client) Retry(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RETRY})
}

// AttachUSB asks the agent to give the device busID of the USB system VM to
// environment, by its identifier: it opens a socket only the QEMU of that
// environment may use.
func (c *Client) AttachUSB(ctx context.Context, busID, environment string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: busID, Environment: environment})
}

// USBHolders gives the environment, by identifier, of each device of the USB
// system VM the agent gave to one.
func (c *Client) USBHolders() map[string]string {
	holders := map[string]string{}
	if vm := c.USBVM(); vm != nil {
		for _, d := range vm.Devices {
			if d.Environment != "" {
				holders[d.BusId] = d.Environment
			}
		}
	}
	return holders
}

// USBCamera tells whether the device busID of the USB system VM declares a
// video function, a camera.
func (c *Client) USBCamera(busID string) bool {
	if vm := c.USBVM(); vm != nil {
		for _, d := range vm.Devices {
			if d.BusId == busID && slices.ContainsFunc(d.Interfaces, func(i *agentv1.UsbInterface) bool { return i.Class == 0x0e || i.Class == 0x10 }) {
				return true
			}
		}
	}
	return false
}

// AcceptKeyboard accepts the keyboard busID of the USB system VM, which waits.
func (c *Client) AcceptKeyboard(ctx context.Context, busID string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_ACCEPT, Id: busID})
}

// Lend lends the device busID of the USB system VM to the computer, kept to
// be lent without question when remember; Unlend gives it back.
func (c *Client) Lend(ctx context.Context, busID string, remember bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_LEND, Id: busID, Enabled: remember})
}

func (c *Client) SetLendPreference(ctx context.Context, mode policy.Lend) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_LEND_PREFERENCE, Id: string(mode)})
}

// ForgetLend asks again for the dock identity, lent without question until
// then (agentv1.RememberedLend).
func (c *Client) ForgetLend(ctx context.Context, identity string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_LEND_FORGET, Id: identity})
}

func (c *Client) Unlend(ctx context.Context, busID string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_UNLEND, Id: busID})
}

// AnswerBluetoothKeyboard accepts or refuses the keyboard of the Bluetooth
// device address, as AcceptKeyboard and RefuseKeyboard for the USB VM.
func (c *Client) AnswerBluetoothKeyboard(ctx context.Context, address string, accept bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_KEYBOARD, Id: address, Enabled: accept})
}

// RefuseKeyboard refuses the keyboard busID of the USB system VM, until it is
// plugged in again.
func (c *Client) RefuseKeyboard(ctx context.Context, busID string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_REFUSE, Id: busID})
}

// DetachUSB closes the socket of the device busID: it goes back to the USB VM.
func (c *Client) DetachUSB(ctx context.Context, busID string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_DETACH, Id: busID})
}
func (c *Client) Level(id string, fallback settings.NetworkLevel) settings.NetworkLevel {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return settings.NetworkUnknown
	}
	// Kept from the cable and from the Wi-Fi, it has no network at all, as
	// one whose network is off: no icon, rather than a failure.
	if slices.Contains(c.state.NoWired, id) && slices.Contains(c.state.NoWifi, id) {
		return settings.NetworkNone
	}
	// Kept from the way the computer is connected, it has no network: no icon
	// either, a choice and not a failure (17 novembre 2026); kept from one
	// way while that is unknown, without the network VM, neither.
	kept := map[string][]string{"wired": c.state.NoWired, "wifi": c.state.NoWifi}[c.state.Medium]
	if !c.state.MediaChoice {
		kept = append(slices.Clone(c.state.NoWired), c.state.NoWifi...)
	}
	if slices.Contains(kept, id) {
		return settings.NetworkNone
	}
	// Kept within its connections, it has no network while one it cannot
	// turn off is down, nor without any on.
	if !slices.Contains(c.state.TunnelsOnly, id) {
		return fallback
	}
	connecting, active := false, false
	for _, t := range c.tunnels {
		active = active || t.Active(id)
		if t.Required(id) {
			// For the office only, away from it: no network either.
			if t.Link == settings.LinkFailed || t.Link == settings.LinkOff || t.Link == settings.LinkAway {
				return settings.NetworkError
			}
			connecting = connecting || t.Link == "connecting"
		}
	}
	if !active {
		return settings.NetworkError
	}
	if connecting {
		return settings.NetworkConnecting
	}
	return fallback
}

// USBFile is a file of a key of the USB system VM (ARCHITECTURE.md 11.6.1).
type USBFile struct {
	BusID string `json:"busId"`
	Path  string `json:"path"`
	Size  uint64 `json:"size"`
}

func (f *USBFile) agent() *agentv1.UsbFile {
	if f == nil {
		return nil
	}
	return &agentv1.UsbFile{BusId: f.BusID, Path: f.Path}
}

// USBFiles lists the files of kind on the keys no environment holds, and the
// keys it could not read, by bus identifier.
func (c *Client) USBFiles(ctx context.Context, kind agentv1.FileKind) ([]USBFile, []string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_FILES, FileKind: kind})
	if err != nil {
		return nil, nil, err
	}
	files := make([]USBFile, len(response.UsbFiles))
	for i, f := range response.UsbFiles {
		files[i] = USBFile{BusID: f.BusId, Path: f.Path, Size: f.Size}
	}
	return files, response.UsbUnreadable, nil
}

// USBLogo reads the logo f, which the agent checks, as a data URL.
func (c *Client) USBLogo(ctx context.Context, f USBFile) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_LOGO, UsbFile: f.agent()})
	if err != nil {
		return "", err
	}
	return response.UsbLogo, nil
}

// USBAuthority reads the certificate f of the private authority of an
// enterprise network, which the agent decodes strictly, in PEM.
func (c *Client) USBAuthority(ctx context.Context, f USBFile) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_AUTHORITY, UsbFile: f.agent()})
	if err != nil {
		return "", err
	}
	return response.UsbAuthority, nil
}

// NetworkCut tells whether the network of an islet is cut at the agent,
// by the person or by the policy.
func (c *Client) NetworkCut(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.state.NoNetwork, id)
}

// SetIsletNetwork cuts the network of an islet, or gives it back, which
// the agent refuses when the policy imposes it cut.
func (c *Client) SetIsletNetwork(ctx context.Context, environment string, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ISLET_NETWORK, Environment: environment, Enabled: on})
}

// SetLocalNetwork lets the environment reach the local network, or the
// Internet only.
func (c *Client) SetLocalNetwork(ctx context.Context, environment string, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_LOCAL_NETWORK, Environment: environment, Enabled: on})
}

// HostEnvironment is the computer itself among the users of a connection
// (State.HostNetwork), as osixia-atoll-agent names it.
const HostEnvironment = "_host"

// SetMedium lets the environment use the network while the computer is
// connected by cable, or by Wi-Fi (wifi), or keeps it from it.
func (c *Client) SetMedium(ctx context.Context, environment string, wifi, on bool) error {
	action := agentv1.Action_ACTION_SET_WIRED
	if wifi {
		action = agentv1.Action_ACTION_SET_WIFI
	}
	return c.call(ctx, &agentv1.Request{Action: action, Environment: environment, Enabled: on})
}

// PortalEnvironment names the tap of the captive portal VM among those the
// agent gives, as osixia-atoll-agent names it.
const PortalEnvironment = "_portal"

// USBRead reads a part of the islet file f, at most length bytes from offset,
// empty at its end. Its bytes come from outside. The state of the agent is left
// out of it: an import makes thousands of these.
func (c *Client) USBRead(ctx context.Context, f USBFile, offset uint64, length uint32) ([]byte, error) {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	response, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_READ, UsbFile: f.agent(), UsbOffset: offset, UsbLength: length})
	if err != nil {
		return nil, err
	}
	return response.UsbData, nil
}

// agent is the private network p as the agent takes it, nil for none.
func (p *Place) agent() *agentv1.Place {
	if p == nil {
		return nil
	}
	return &agentv1.Place{Id: p.ID, Name: p.Name, AllowedIps: p.AllowedIPs, Dns: p.DNS, DnsDomains: p.DNSDomains, ProbeUrl: p.ProbeURL, ProbeText: p.ProbeText, ProbeSigner: p.ProbeSigner, ProbeFingerprint: p.ProbeFingerprint, OnSite: p.OnSite}
}

// SetRunning tells the agent which environments run or are paused: a tunnel
// none of them uses stays down; and started, all those whose VM runs, is
// paused or saved, their network cut or not, which the agent never takes
// in their state of base (ARCHITECTURE.md 12.9). It is told again if the
// agent starts anew.
func (c *Client) SetRunning(ctx context.Context, running, started []string) error {
	list, all := slices.Clone(running), slices.Clone(started)
	slices.Sort(list)
	slices.Sort(all)
	c.mu.Lock()
	same := c.runningWant && c.runningSent && slices.Equal(list, c.running) && slices.Equal(all, c.started)
	c.running, c.started, c.runningWant = list, all, true
	c.mu.Unlock()
	if same {
		return nil
	}
	_, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING, Running: list, Started: all})
	c.mu.Lock()
	if err == nil && slices.Equal(list, c.running) && slices.Equal(all, c.started) {
		c.runningSent = true
	}
	c.mu.Unlock()
	return err
}

// RequiredIsletsStarted sets the start of the attempt for the agent.
func (c *Client) RequiredIsletsStarted(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REQUIRED_ISLETS_STARTED})
}

// AddIslet asks the agent to trust one islet more (ARCHITECTURE.md 12.10):
// it chooses its identifier and its link, which Tap then gives, and keeps
// the publisher and the islet of its manifest, which it verifies itself,
// and the instance of the policy it is made for, empty for none, which it
// checks against the policy (12.11).
func (c *Client) AddIslet(ctx context.Context, manifest, signature []byte, instance string) (string, error) {
	r, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET, IsletManifest: manifest, IsletSignature: signature, IsletInstance: instance})
	if err != nil {
		return "", err
	}
	if !validIslet.MatchString(r.Islet) || r.EnvironmentTaps[r.Islet] == "" {
		return "", errors.New("L’îlot n’a pas pu être ajouté.")
	}
	return r.Islet, nil
}

// KeepIsletImage asks the agent to keep the image of an islet, or a base,
// with the images common to the people of the computer (ARCHITECTURE.md
// 2.1): it verifies the manifest and copies the disk prepared at disk, kept
// only if it is the one of the manifest. The copy runs on its own in the
// agent: asked again at each of its changes (watch), told to progress, until
// it ends. Without callMu: the other actions of the person go on meanwhile.
func (c *Client) KeepIsletImage(ctx context.Context, manifest, signature []byte, disk string, progress func(done, total int64)) error {
	return c.KeepIsletImageFromCatalog(ctx, manifest, signature, disk, nil, progress)
}
func (c *Client) KeepIsletImageFromCatalog(ctx context.Context, manifest, signature []byte, disk string, proof *agentv1.SignedCatalog, progress func(int64, int64)) error {
	request := &agentv1.Request{Action: agentv1.Action_ACTION_KEEP_ISLET_IMAGE, IsletManifest: manifest, IsletSignature: signature, IsletDiskPath: disk}
	if proof != nil {
		request.IsletCatalogs = []*agentv1.SignedCatalog{proof}
	}
	for {
		response, err := c.request(ctx, request)
		if err != nil {
			return err
		}
		keep := response.IsletImageKeep
		switch {
		case keep == nil:
			return errors.New("L’îlot n’a pas pu être ajouté.")
		case keep.Finished && keep.Error != "":
			return agentipc.CodeError(keep.ErrorCode, keep.Error)
		case keep.Finished:
			return nil
		}
		if progress != nil {
			progress(keep.Done, keep.Total)
		}
		if err := c.watch(ctx); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// RemoveIslet asks the agent to no longer trust an islet added, after
// erasing what it keeps for it.
func (c *Client) RemoveIslet(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_ISLET, Environment: id})
}

// managedCall sends an action on an islet piloted by osixia-atoll-agent, whose
// answer carries only its result: never published as the state of the
// agent, which it would empty (catalogs and their keys, networks, rights)
// until the next watch. The watch follows what the action changed.
func (c *Client) managedCall(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	c.callMu.Lock()
	defer c.callMu.Unlock()
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	return ipc.Call(ctx, r)
}

// FreezeIslet has osixia-atoll-agent freeze the stopped islet id as a personal image
// over its own (ARCHITECTURE.md 12.11), and gives the print of that image.
func (c *Client) FreezeIslet(ctx context.Context, id string) (string, error) {
	r, err := c.managedCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_FREEZE, Environment: id})
	if err != nil {
		return "", err
	}
	if !validPrint.MatchString(r.ManagedFrozenImage) {
		return "", errors.New("L’état de cet îlot n’a pas pu être copié. Réessayez.")
	}
	return r.ManagedFrozenImage, nil
}

// DiscardFrozenImage has osixia-atoll-agent remove the frozen image print of the
// islet id, which a copy could not take.
func (c *Client) DiscardFrozenImage(ctx context.Context, id, print string) error {
	_, err := c.managedCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN, Environment: id, Id: print})
	return err
}

// SwitchIsletVersion has osixia-atoll-agent put the stopped islet id on the new
// version it prepared for it (ARCHITECTURE.md 11.2.1).
func (c *Client) SwitchIsletVersion(ctx context.Context, id string) error {
	_, err := c.managedCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION, Environment: id})
	return err
}

// ExportIsletStage has osixia-atoll-agent prepare, or remove, the current disk and
// firmware of the stopped islet id for the export transfer (ARCHITECTURE.md 8.6).
func (c *Client) ExportIsletStage(ctx context.Context, id, transfer string, prepare bool) error {
	_, err := c.managedCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE, Environment: id, Id: transfer, Enabled: prepare})
	return err
}

// RestoreIslet has osixia-atoll-agent give the new islet id the disk and firmware
// of the current import: the agent finds them, never the interface.
func (c *Client) RestoreIslet(ctx context.Context, id string) error {
	_, err := c.managedCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_RESTORE, Environment: id})
	return err
}

// validPrint is the form of the print of an image.
var validPrint = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (c *Client) AuthorizeIsletReset(ctx context.Context, id string) error {
	// Check compatibility before asking the guest to close. Older agents
	// reject unknown fields and cannot perform the confirmed reset.
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, Environment: id, ConfirmIsletReset: true})
}

func (c *Client) AuthorizeIsletRemoval(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, Environment: id})
}

// validIslet is the form of the identifier the agent gives an islet added.
// IsletInstance gives the name the policy designates the islet id by, as
// osixia-atoll-agent keeps it, empty when it gave none.
func (c *Client) IsletInstance(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isletInstances[id]
}

var validIslet = regexp.MustCompile(`^` + agentipc.IsletIDPattern + `$`)

// Admin is the administrator mode of the computer (ARCHITECTURE.md 12.10):
// Available once the agent told it; Protected when a code protects the
// reserved functions (without one, always Open); Until and RetryAfter in
// milliseconds since 1970, 0 without.
type Admin struct {
	Available  bool  `json:"available"`
	Protected  bool  `json:"protected"`
	Open       bool  `json:"open"`
	Until      int64 `json:"until"`
	RetryAfter int64 `json:"retryAfter"`
	// CodeRequired: the organisation requires a code and none is set;
	// every reserved function stays closed until one is.
	CodeRequired bool `json:"codeRequired"`
	// Closed: the organisation allows no administration on this computer;
	// the mode does not open, the code only helping a person who forgot
	// theirs.
	Closed bool `json:"closed"`
	// Awaiting: the organisation has not received the first administrator
	// code of the computer yet; the mode does not open until then.
	Awaiting bool `json:"awaiting"`
}

// Vault describes the personal vault and the ways to open it.
type Vault struct {
	Available bool `json:"available"`
	Exists    bool `json:"exists"`
	// MinSecret is the fewest characters of a new code, 0 for none.
	MinSecret int32 `json:"minSecret"`
	// KeyOffered: a security key may protect the vault here; Key: the
	// vault opens by the key of the person, whose code is asked.
	KeyOffered bool `json:"keyOffered"`
	Key        bool `json:"key"`
	// AdministratorRecovers: the administrator code opens the vault again,
	// in place of a recovery code.
	AdministratorRecovers bool `json:"administratorRecovers"`
	// MinKeyCode is the fewest characters of the code given to a security
	// key that has none; KeyRequired: the policy leaves the security key
	// alone to choose (ARCHITECTURE.md 6.0.1).
	MinKeyCode    int32  `json:"minKeyCode"`
	KeyRequired   bool   `json:"keyRequired"`
	KeyRequiredBy string `json:"keyRequiredBy,omitempty"`
}

// Vault gives the vault as the agent last told it.
func (c *Client) Vault() Vault {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vault == nil || !c.state.Available {
		return Vault{}
	}
	return Vault{Available: c.vault.Available, Exists: c.vault.Exists, MinSecret: c.vault.MinSecret, KeyOffered: c.vault.KeyOffered, Key: c.vault.Key, AdministratorRecovers: c.vault.AdministratorRecovers, MinKeyCode: c.vault.MinKeyCode, KeyRequired: c.vault.KeyRequired, KeyRequiredBy: c.vault.KeyRequiredBy}
}

// Admin gives the administrator mode as the agent last told it.
func (c *Client) Admin() Admin {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.admin == nil || !c.state.Available {
		return Admin{}
	}
	return Admin{Available: true, Protected: c.admin.Protected, Open: c.admin.Open, Until: c.admin.Until * 1000, RetryAfter: c.admin.RetryAfter * 1000, CodeRequired: c.admin.CodeRequired, Closed: c.admin.Closed, Awaiting: c.admin.Awaiting}
}

// AdminUnlock opens the administrator mode with code; AdminLock ends it;
// SetAdminCode chooses, changes or, empty, removes the code, while it is
// open. The code passes once, never kept.
func (c *Client) AdminUnlock(ctx context.Context, code string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: code})
}
func (c *Client) AdminLock(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK})
}
func (c *Client) SetAdminCode(ctx context.Context, current, code string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: code, AdminCurrentCode: current})
}

// TrustedCatalog is a catalog of islets this computer trusts beside that of
// Osixia (ARCHITECTURE.md 12.9), as the agent keeps it.
type TrustedCatalog struct {
	ServerPin string
	URL       string
	Publisher string
	Name      string
	Key       ed25519.PublicKey
	// Builtin tells one preinstalled with this build of Atoll
	// (contracts/distribution), which may be removed as the others.
	Builtin bool
	// Given tells a private catalog the policy of the person gives her:
	// not removed by her, its token asked to the agent (CatalogToken).
	Given bool
}

// Catalogs gives the catalogs trusted, as the agent last told them.
func (c *Client) Catalogs() []TrustedCatalog {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return nil
	}
	return slices.Clone(c.catalogs)
}

// AddCatalog asks the agent to trust a catalog and the key of its
// publisher; RemoveCatalog no longer the one at address. Both are reserved.
func (c *Client) AddCatalog(ctx context.Context, t TrustedCatalog, raw, sig []byte) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_CATALOG, IsletCatalogs: []*agentv1.SignedCatalog{{Catalog: raw, Signature: sig}}, Catalog: &agentv1.TrustedCatalog{Url: t.URL, Publisher: t.Publisher, Name: t.Name, Key: t.Key, ServerPin: t.ServerPin}})
}
func (c *Client) RemoveCatalog(ctx context.Context, address string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_CATALOG, Catalog: &agentv1.TrustedCatalog{Url: address}})
}

const (
	watchPause = 100 * time.Millisecond
	retryPause = 2 * time.Second
)

// watch waits for the next change of the agent after the state kept, and
// keeps it. It does not hold callMu: the actions of the person go on while
// it waits; publish keeps the newer of the two.
func (c *Client) watch(ctx context.Context) error {
	c.mu.Lock()
	instance, revision := c.instance, c.revision
	c.mu.Unlock()
	return c.watchAfter(ctx, instance, revision)
}

func (c *Client) watchAfter(ctx context.Context, instance, revision uint64) error {
	_, err := c.request(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WATCH, Instance: instance, Revision: revision})
	return err
}

// available tells whether the agent answered last.
func (c *Client) available() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Available
}

// Wait waits for the next change of the agent, at most a few seconds.
func (c *Client) Wait(ctx context.Context) error { return c.watch(ctx) }

// EnrolOrgVPN gives the connection of the private network of the
// organisation key the answer of the organisation to the request of this
// computer: its addresses in a tunnel of WireGuard, or its certificate on a
// key, which osixia-atoll-agent reads; reserved to the administrator mode.
func (c *Client) EnrolOrgVPN(ctx context.Context, key string, addresses []string, certificate *USBFile) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: key, VpnAddresses: addresses, UsbFile: certificate.agent()})
}

// SaveOrgVPNRequest writes the request of this computer for the private
// network of the organisation key on the key busID, and gives the path
// written; osixia-atoll-agent chooses the name and the content.
func (c *Client) SaveOrgVPNRequest(ctx context.Context, key, busID string) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_ORG_VPN_REQUEST, Id: key, UsbDevice: busID})
	if err != nil {
		return "", err
	}
	if len(response.UsbFiles) != 1 {
		return "", errors.New("La demande n’a pas pu être écrite sur la clé.")
	}
	return response.UsbFiles[0].Path, nil
}

// ChangeComputerVPNKey has osixia-atoll-agent make a new key of this
// computer for its own private network, in place of the former; reserved to
// the administrator mode.
func (c *Client) ChangeComputerVPNKey(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_COMPUTER_VPN_KEY})
}

// SetOrgVPNLogin gives the connection of IKEv2 of the private network of
// the organisation key the account of the person; both empty, forgets it.
func (c *Client) SetOrgVPNLogin(ctx context.Context, key, identity, password string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: key, VpnIdentity: identity, VpnPassword: password})
}

// ikev2Of is what the interface knows of the IKEv2 settings of v.
func ikev2Of(v *agentv1.Vpn) *IKEv2 {
	if v.Ikev2 == nil {
		return nil
	}
	return &IKEv2{ServerID: v.Ikev2.ServerId, Identity: v.Ikev2.Identity, CA: v.Ikev2.Ca, Algorithms: algorithmsOf(v.Ikev2.Algorithms)}
}

// PolicyExport is a completed export and its freshly drawn code, returned
// only by this action, never kept in the shared state or watch responses;
// so are the activation codes of an export for an organisation file.
type PolicyExport struct {
	Path        string               `json:"path"`
	Code        string               `json:"code"`
	Activations []TransferActivation `json:"activations,omitempty"`
	Warning     string               `json:"warning,omitempty"`
}

func (c *Client) ExportPolicy(ctx context.Context, busID, password string, unprotected bool, selection *agentv1.TransferSelection, administratorCode, id string) (PolicyExport, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_EXPORT_POLICY, Id: id, UsbDevice: busID, PolicyPassword: password, Enabled: unprotected, Transfer: selection, AdminCode: administratorCode})
	if err != nil {
		return PolicyExport{}, err
	}
	if len(response.UsbFiles) != 1 {
		return PolicyExport{}, errors.New("Les réglages n’ont pas pu être écrits sur la clé.")
	}
	result := PolicyExport{Path: response.UsbFiles[0].Path, Code: response.PolicyExportCode, Warning: response.Warning}
	for _, a := range response.TransferActivations {
		result.Activations = append(result.Activations, TransferActivation{Person: a.Person, Name: settings.DisplayName(a.Name, ""), Code: a.Code})
	}
	return result, nil
}

// PolicyImport distinguishes a generated export code from an exact password.
type TransferActivation struct {
	Person string `json:"person"`
	Name   string `json:"name"`
	Code   string `json:"code"`
}

// shownSelection gives what an export contains with its names as the person
// reads them: they come from whoever made it.
func shownSelection(s *agentv1.TransferSelection) *agentv1.TransferSelection {
	for _, p := range s.GetPeople() {
		p.Name = settings.DisplayName(p.Name, "")
		for _, names := range []map[string]string{p.IsletNames, p.SecretNames} {
			for key, name := range names {
				names[key] = settings.DisplayName(name, "")
			}
		}
	}
	return s
}

func (c *Client) ReadPendingImportRepairs(ctx context.Context, code string) ([]*agentv1.TransferPerson, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RECOVER_PENDING_IMPORT, AdminCode: code})
	if err != nil {
		return nil, err
	}
	return shownSelection(response.GetTransfer()).GetPeople(), nil
}

func (c *Client) RepairPendingImport(ctx context.Context, id, code, activation string) (TransferActivation, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RECOVER_PENDING_IMPORT, PersonId: id, AdminCode: code, PolicyPassword: activation})
	if err != nil {
		return TransferActivation{}, err
	}
	if len(response.TransferActivations) != 1 {
		return TransferActivation{}, errors.New("Cet import n’a pas pu être repris.")
	}
	repaired := response.TransferActivations[0]
	return TransferActivation{Person: repaired.Person, Name: settings.DisplayName(repaired.Name, ""), Code: repaired.Code}, nil
}

type PolicyImport struct {
	Activations   []TransferActivation       `json:"activations,omitempty"`
	NeedsPassword bool                       `json:"needsPassword"`
	GeneratedCode bool                       `json:"generatedCode"`
	Message       string                     `json:"message"`
	Selection     *agentv1.TransferSelection `json:"selection,omitempty"`
}

func (c *Client) CancelPolicyTransfer(ctx context.Context, id string) error {
	// The transfer itself owns callMu. Cancellation needs a separate
	// connection and its snapshot must not replace the transfer response.
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	response, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_POLICY_TRANSFER, Id: id})
	if err != nil {
		return err
	}
	if response.Error != "" {
		return errors.New(response.Error)
	}
	return nil
}

// DuplicatePerson is a local model import: PersonId is its source, no USB file.
func (c *Client) DuplicatePerson(ctx context.Context, source string, selection *agentv1.TransferSelection, administratorCode, id string) (PolicyImport, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_POLICY, PersonId: source, Transfer: selection, AdminCode: administratorCode, Id: id})
	if err != nil {
		return PolicyImport{}, err
	}
	result := PolicyImport{Message: response.Warning}
	for _, a := range response.TransferActivations {
		result.Activations = append(result.Activations, TransferActivation{Person: a.Person, Name: settings.DisplayName(a.Name, ""), Code: a.Code})
	}
	if len(result.Activations) != 1 {
		return PolicyImport{}, errors.New("La nouvelle personne n’a pas pu être préparée.")
	}
	return result, nil
}

func (c *Client) ImportPolicy(ctx context.Context, f USBFile, password string, selection *agentv1.TransferSelection, id string) (PolicyImport, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_POLICY, Id: id, UsbFile: f.agent(), PolicyPassword: password, Transfer: selection})
	if response != nil && response.PolicyNeedsPassword && password == "" {
		return PolicyImport{NeedsPassword: true, GeneratedCode: response.PolicyGeneratedCode}, nil
	}
	if err != nil {
		return PolicyImport{}, err
	}
	result := PolicyImport{Message: response.Warning, Selection: shownSelection(response.Transfer)}
	for _, activation := range response.TransferActivations {
		result.Activations = append(result.Activations, TransferActivation{Person: activation.Person, Name: settings.DisplayName(activation.Name, ""), Code: activation.Code})
	}
	return result, nil
}

// CompleteIsletReset follows a successful reset, never its authorization.
func (c *Client) CompleteIsletReset(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_COMPLETE_ISLET_RESET, Environment: id})
}

// Person is a person of the computer, as osixia-atoll-agent names them.
type Person struct {
	ImportPending bool   `json:"importPending"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	Admitted      bool   `json:"admitted"`
	// Open: the person of this start.
	Open bool `json:"open"`
	// AccountName and AccountGone tell, to the administrator mode of a
	// session added to a Linux, the account of a person of another session:
	// its name, or that the Linux no longer has it (ARCHITECTURE.md 6.2).
	AccountName string `json:"accountName,omitempty"`
	AccountGone bool   `json:"accountGone,omitempty"`
}

// Persons gives the people of the computer, the one open marked.
// RetainedInputs are the keyboards and mice the person open retained
// (ARCHITECTURE.md 2.1).
func (c *Client) RetainedInputs() []*agentv1.RetainedInput {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return nil
	}
	out := make([]*agentv1.RetainedInput, 0, len(c.retained))
	for _, r := range c.retained {
		out = append(out, proto.Clone(r).(*agentv1.RetainedInput))
	}
	return out
}

// ForgetInput forgets, for the person open, the keyboard or the mouse
// retained id; nobody retaining it any more, the computer forgets it.
func (c *Client) ForgetInput(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_FORGET_INPUT, Id: id})
}

func (c *Client) Persons() []Person {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := slices.Clone(c.persons)
	for i := range list {
		list[i].Open = list[i].ID == c.person
	}
	return list
}

// AddPerson adds a person named name, with no policy; their identifier.
func (c *Client) AddPerson(ctx context.Context, name string) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_PERSON, PersonName: name})
	if err != nil {
		return "", err
	}
	return response.PersonAdded, nil
}

// StartPerson makes the next start that of id (« Commencer maintenant »).
func (c *Client) StartPerson(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_START_PERSON, PersonId: id})
}

// ActivationCode draws an activation code for id (« Plus tard »).
func (c *Client) ActivationCode(ctx context.Context, id, administratorCode string) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_NEW_ACTIVATION_CODE, PersonId: id, AdminCode: administratorCode})
	if err != nil {
		return "", err
	}
	return response.ActivationCode, nil
}

// RenamePerson names the person id.
func (c *Client) RenamePerson(ctx context.Context, id, name string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RENAME_PERSON, PersonId: id, PersonName: name})
}

func (c *Client) ReadExportOptions(ctx context.Context, administratorCode string, people []string) (*agentv1.TransferSelection, error) {
	var selection *agentv1.TransferSelection
	if len(people) > 0 {
		selection = &agentv1.TransferSelection{}
		for _, id := range people {
			selection.People = append(selection.People, &agentv1.TransferPerson{Key: id})
		}
	}
	r, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_EXPORT_POLICY, AdminCode: administratorCode, Transfer: selection})
	if err != nil {
		return nil, err
	}
	return shownSelection(r.Transfer), nil
}

// RemovePerson is reserved to the administrator: on our ISO, or in an
// added session for the person of another account. The agent
// decides which identity is open and constructs every deletion path itself.
func (c *Client) RemovePerson(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_PERSON, PersonId: id})
}

// AddIsletFromCatalog is AddIslet for an islet of the catalog proof, which
// follows tag, chosen by the person, latest when empty (ARCHITECTURE.md
// 12.9, « Étiquettes »), or without one that of the islet tagOf.
func (c *Client) AddIsletFromCatalog(ctx context.Context, manifest, signature []byte, instance, tag, tagOf string, proof *agentv1.SignedCatalog) (string, error) {
	request := &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET, IsletManifest: manifest, IsletSignature: signature, IsletInstance: instance, IsletTag: tag, IsletTagOf: tagOf}
	if proof != nil {
		request.IsletCatalogs = []*agentv1.SignedCatalog{proof}
	}
	r, err := c.exchange(ctx, request)
	if err != nil {
		return "", err
	}
	if !validIslet.MatchString(r.Islet) || r.EnvironmentTaps[r.Islet] == "" {
		return "", errors.New("L’îlot n’a pas pu être ajouté.")
	}
	return r.Islet, nil
}
