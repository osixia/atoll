// Package desktop is the Wails backend: it exposes the interface API, manages
// the window modes and sends the host states to the Osixia Atoll bars, whose clicks
// open the views (ARCHITECTURE.md 10.7).
package desktop

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/ui/internal/about"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"

	"github.com/osixia/atoll/contracts/agentipc"
	devicekinds "github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/audio"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/capture"
	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/filesend"
	"github.com/osixia/atoll/ui/internal/gatewayclient"
	"github.com/osixia/atoll/ui/internal/hostsettings"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/pointer"
	"github.com/osixia/atoll/ui/internal/power"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
	"github.com/osixia/atoll/ui/internal/speaker"
	"github.com/osixia/atoll/ui/internal/speech"
	"github.com/osixia/atoll/ui/internal/station"
)

// View is the window mode: a compact control, the full interface, or the
// question of turning off or locking the computer asked alone, over the
// veils as the full interface.
type View string

const (
	ViewMini   View = "mini"
	ViewFull   View = "full"
	ViewDialog View = "dialog"
)

// Window sizes in pixels. The compact views fit the height of their content
// (fitMini), from MiniMinHeight to MiniMaxHeight, the same for all of them;
// MiniHeight is only the size of the window before its first view.
const (
	MiniWidth, MiniHeight = bar.CompactWidth, 350
	MiniMinHeight         = 75
	MiniMaxHeight         = 680
	// The space kept between a compact view and the bottom of its screen.
	MiniScreenMargin = 8
	// The full interface without bars; with them, it takes its screen under
	// the bar (bar.FullSize).
	FullWidth, FullHeight = 1200, 760
)

// Window titles, matched by the compositor placement rules.
const (
	MiniTitle            = "Osixia Atoll · Son"
	MiniWiFiTitle        = "Osixia Atoll · Wi-Fi"
	MiniCableTitle       = "Osixia Atoll · Câble"
	MiniDevicesTitle     = "Osixia Atoll · Périphériques"
	MiniBluetoothTitle   = "Osixia Atoll · Bluetooth"
	MiniCameraTitle      = "Osixia Atoll · Caméra"
	MiniEnergyTitle      = "Osixia Atoll · Énergie"
	MiniDisplayTitle     = "Osixia Atoll · Écran"
	MiniEnvironmentTitle = bar.CompactEnvironmentTitle
	MiniConnectionTitle  = "Osixia Atoll · Connexion"
	MiniFilesTitle       = "Osixia Atoll · Envoi de fichiers"
	MiniControlTitle     = "Osixia Atoll · Centre de contrôle"
	MiniShutdownTitle    = "Osixia Atoll · Éteindre ou verrouiller"
	// FullTitle names the full interface without bars; with them, its title
	// names its screen (bar.FullTitle).
	FullTitle = "Osixia Atoll"
)

// Device is what the compact view shows: the Wi-Fi, the network ports, the
// USB devices, the Bluetooth devices, the power, the screens, the
// environments, to choose the one of a screen, or the connection of the
// environment shown: its network profile and its tunnels.
type Device string

const (
	DeviceCamera Device = "camera"
	DeviceWiFi   Device = "wifi"
	DeviceCable  Device = "cable"
	// DeviceUSB opens the view « Périphériques » of the islet, USB and Bluetooth
	// together; its name stays that of the target of the bar.
	DeviceUSB         Device = "usb"
	DeviceBluetooth   Device = "bluetooth"
	DeviceEnergy      Device = "energy"
	DeviceDisplay     Device = "display"
	DeviceEnvironment Device = "environment"
	DeviceConnection  Device = "connection"
	// DeviceFiles is the view of the sends between islets (ARCHITECTURE.md 11.7).
	DeviceFiles     Device = "files"
	DeviceClipboard Device = "clipboard"
	// DeviceControl is the Control centre of the status capsule of the bar:
	// what is touched less often, each tile opening its compact view.
	DeviceControl   Device = "control"
	DeviceAttention Device = "attention"
	// The states of the bar, its icons (ARCHITECTURE.md 10.7): a reduced
	// protection, the administrator mode, the updates. Their view says it
	// and leads to their page; only Osixia Atoll opens the full window.
	DeviceProtection Device = "protection"
	DeviceAdmin      Device = "admin"
	DeviceUpdates    Device = "updates"
	// DeviceDisk is the protection of the disk going on, on our ISO after
	// the installation (ARCHITECTURE.md 6.0.1).
	DeviceDisk Device = "disk"
	// DeviceShutdown asks, from the Control centre, what the computer does:
	// turn off, lock, leave the session. The power key asks it in a window
	// of its own over the veils (ViewDialog).
	DeviceShutdown Device = "shutdown"
	// DeviceAbout is the compact À propos, from the lifebuoy of the
	// Control centre: whether things go well, whom to call, what they ask.
	DeviceAbout Device = "about"
)

// devices maps the bar targets to the compact views and their page in the
// full interface.
var devices = map[string]struct {
	device Device
	panel  string
}{
	"wifi": {DeviceWiFi, "network"}, "cable": {DeviceCable, "network"},
	"camera": {DeviceCamera, "devices"},
	"usb":    {DeviceUSB, "devices"}, "bluetooth": {DeviceBluetooth, "devices"}, "energy": {DeviceEnergy, "energy"},
	"display": {DeviceDisplay, "screen"}, "environment": {DeviceEnvironment, "home"}, "connection": {DeviceConnection, "network"},
	"files":      {DeviceFiles, "devices"},
	"clipboard":  {DeviceClipboard, "devices"},
	"control":    {DeviceControl, "home"},
	"attention":  {DeviceAttention, "home"},
	"protection": {DeviceProtection, "protection"}, "admin": {DeviceAdmin, "settings"}, "updates": {DeviceUpdates, "updates"},
	"disk":     {DeviceDisk, "home"},
	"shutdown": {DeviceShutdown, "home"}, "about": {DeviceAbout, "about"},
}

// State is the complete interface state returned by Snapshot.
type State struct {
	Transfer          TransferSettings `json:"transfer"`
	BarIndicators     bar.Indicators   `json:"barIndicators"`
	BatteryPercentage bool             `json:"batteryPercentage"`
	// AskDevices: a device that appears waits for the person's choice
	// (ARCHITECTURE.md 10.4).
	AskDevices bool `json:"askDevices"`
	// Airplane tells the airplane mode on (setAirplane).
	Airplane bool `json:"airplane"`
	View     View `json:"view"`
	// Waves is how the waves behind the interface show.
	Waves preferences.Waves `json:"waves"`
	// WavesSaving tells that the waves stand still while the energy profile
	// saves energy, whatever Waves says (organization.go).
	WavesSaving bool `json:"wavesSaving"`
	// BackgroundPicture is the version of the picture behind the waves, 0 for
	// none (background.URL).
	BackgroundPicture int64 `json:"backgroundPicture"`
	// HomeCards is the look of the cards of the home page.
	HomeCards preferences.HomeCards `json:"homeCards"`
	// AppearanceImposed is what of the appearance the policy imposes.
	AppearanceImposed AppearanceImposed `json:"appearanceImposed"`
	// PolicyImposed is what of the settings of the computer it imposes.
	PolicyImposed PolicyImposed `json:"policyImposed"`
	// Locked are the settings the MDM locks, for the person or for
	// everyone (mdm_locks.go).
	Locked map[string]policy.Lock `json:"locked,omitempty"`
	// UpdateRules are the rules of the updates of the computer and of its
	// islets (updates.go).
	UpdateRules    UpdateRules             `json:"updateRules"`
	ComputerLimits map[string]policy.Limit `json:"computerLimits"`
	// AdminCodeRequired: the configuration of the computer requires an
	// administrator code (admin_code_required.go).
	AdminCodeRequired bool `json:"adminCodeRequired"`
	// PersonLimits are the bounded settings of the policy of the person
	// open: the delay of the portal page and the interval of the automatic
	// backups.
	PersonLimits map[string]policy.Limit `json:"personLimits"`
	// BatteryGuard is the battery as osixia-atoll-agent watches it, BatteryRules
	// the thresholds of the computer (battery.go).
	BatteryGuard agentclient.BatteryGuard `json:"batteryGuard"`
	BatteryRules BatteryRules             `json:"batteryRules"`
	// CodeRules are the form of a new code of unlocking the policy of the
	// person gives, for the administrator (code_rules.go).
	CodeRules CodeRules `json:"codeRules"`
	// StartOff is the wait of the start screen left alone, nil out of our
	// ISO.
	StartOff *StartOff `json:"startOff"`
	// MemoryReserve is the memory kept for this computer (memory_reserve.go).
	MemoryReserve MemoryReserve `json:"memoryReserve"`
	// BlockedModules are the kernel modules forbidden, nil out of our ISO
	// (blocked_modules.go).
	BlockedModules *[]string `json:"blockedModules"`
	// HardwareOff are the kinds of hardware cut, nil out of our ISO
	// (hardware_off.go).
	HardwareOff *[]string `json:"hardwareOff"`
	// SecureJournal is whether the secure journal is on, nil out of our
	// ISO (secure_journal.go).
	SecureJournal *bool `json:"secureJournal"`
	// JournalKeyWaiting: its verification key waits to be shown, once.
	JournalKeyWaiting bool         `json:"journalKeyWaiting"`
	TimeServers       *TimeServers `json:"timeServers,omitempty"`
	// OwnAddresses is whether the person may enter a fixed address
	// (fixed_addresses.go).
	OwnAddresses bool `json:"ownAddresses"`
	// JournalRetention is the longest the journal keeps an entry, nil out
	// of our ISO (journal_retention.go).
	JournalRetention *JournalRetention `json:"journalRetention"`
	// ComputerErase is how this computer would be erased, on our ISO only.
	ComputerErase *agentclient.ComputerErase `json:"computerErase"`
	// IsletUpdates are the new versions of the islets (islet_updates.go).
	IsletUpdates IsletUpdates `json:"isletUpdates"`
	// MicrophoneUsedBy are the islets that take the microphone now, KeyCopy
	// that an islet is being copied from a USB key: told before a change of
	// protection cuts them (ARCHITECTURE.md 11.6.5).
	MicrophoneUsedBy []string      `json:"microphoneUsedBy,omitempty"`
	KeyCopy          bool          `json:"keyCopy,omitempty"`
	SystemUpdate     *SystemUpdate `json:"systemUpdate,omitempty"`
	// CertificateNotice is when the end of the certificate of this computer
	// in a private network of the organisation is told, as the policy says.
	CertificateNotice policy.CertificateNotice `json:"certificateNotice"`
	// OrgNetworks are the Wi-Fi networks and the cable of the organisation
	// (orgnetworks.go).
	OrgNetworks OrgNetworks `json:"orgNetworks"`
	// NetworkCertificate is the certificate of this computer for the
	// enterprise networks (network_certificate.go), absent without use.
	NetworkCertificate *agentclient.NetworkCertificate `json:"networkCertificate,omitempty"`
	// Visible tells whether the window shows: shown before the page was
	// ready, at startup, the page missed the view change that reveals it.
	Visible bool   `json:"visible"`
	Device  Device `json:"device"`
	// FilesSource is the islet whose send the view of the files shows.
	FilesSource   string `json:"filesSource"`
	FilesRevision uint64 `json:"filesRevision"`
	// FilesBack lists the sources whose islet the destination of their send
	// covers on the screen of the view, since its « Afficher »: the view of
	// the send offers to go back to it.
	FilesBack                 []string                     `json:"filesBack"`
	Panel                     string                       `json:"panel"`
	Audio                     audio.Level                  `json:"audio"`
	AudioError                string                       `json:"audioError"`
	Microphone                audio.Level                  `json:"microphone"`
	MicrophoneError           string                       `json:"microphoneError"`
	VoiceEnhancement          bool                         `json:"voiceEnhancement"`
	VoiceEnhancementAvailable bool                         `json:"voiceEnhancementAvailable"`
	VoiceEnhancementError     string                       `json:"voiceEnhancementError"`
	Speakers                  []audio.Device               `json:"speakers"`
	Microphones               []audio.Device               `json:"microphones"`
	AudioDevicesError         string                       `json:"audioDevicesError"`
	USBPriority               audio.USBPriorityState       `json:"usbPriority"`
	Networks                  []settings.Network           `json:"networks"`
	SavedNetworks             []settings.SavedNetwork      `json:"savedNetworks"`
	NetworkError              string                       `json:"networkError"`
	WiFiRadio                 settings.WiFiRadio           `json:"wifiRadio"`
	Ethernet                  []settings.EthernetInterface `json:"ethernet"`
	EthernetError             string                       `json:"ethernetError"`
	Power                     power.State                  `json:"power"`
	Tunnels                   []settings.Tunnel            `json:"tunnels"`
	VPN                       agentclient.State            `json:"vpn"`
	Portal                    settings.Portal              `json:"portal"`
	// Internet is what the test of connectivity found (settings.Snapshot).
	Internet     string                `json:"internet"`
	Devices      []settings.Device     `json:"devices"`
	DevicesError string                `json:"devicesError"`
	DeviceAccess settings.DeviceAccess `json:"deviceAccess"`
	// FileSending is the rule of the sends between islets, and FileOffers
	// their offers and sends (ARCHITECTURE.md 11.7).
	FileSending       FileSending                  `json:"fileSending"`
	ClipboardProgress *ClipboardProgress           `json:"clipboardProgress,omitempty"`
	ClipboardSending  FileSending                  `json:"clipboardSending"`
	GuestUpdates      map[string]GuestUpdateStatus `json:"guestUpdates"`
	// GuestServices: the islets whose Osixia Atoll service is connected, with
	// its version, empty when unknown.
	GuestServices map[string]string `json:"guestServices"`
	// AnsweringIslets: those whose system answered osixia-atoll-agent once;
	// SilentIslets: those of them open without answering, without network
	// nor USB devices (ARCHITECTURE.md 11.1).
	AnsweringIslets []string `json:"answeringIslets"`
	SilentIslets    []string `json:"silentIslets"`
	// NetworklessIslets: the open islets whose network could not be
	// plugged, tried again by osixia-atoll-agent; IsletDeviceFailures: the
	// devices that could not be given to them.
	NetworklessIslets   []string             `json:"networklessIslets"`
	IsletDeviceFailures []IsletDeviceFailure `json:"isletDeviceFailures"`
	// StoragePaused: the islets osixia-atoll-agent paused for want of room
	// and not opened since (ARCHITECTURE.md 11.2.3).
	StoragePaused []string           `json:"storagePaused"`
	FileOffers    []filesend.Offer   `json:"fileOffers"`
	Bluetooth     settings.Bluetooth `json:"bluetooth"`
	Pointer       pointer.State      `json:"pointer"`
	Keyboard      keyboard.State     `json:"keyboard"`
	Display       display.State      `json:"display"`
	Lock          station.Lock       `json:"lock"`
	// Leaving is the shutdown under way, shown on the whole screen until
	// the end (ARCHITECTURE.md 11.1.2).
	Leaving *Leaving `json:"leaving,omitempty"`
	// Environment is the identifier of the environment shown on the screen
	// whose bar opened the view, empty without.
	Environment string `json:"environment"`
	// Output is the screen whose bar opened the view, empty without bars.
	Output string `json:"output"`
	// HighContrast tells whether the windows show in high contrast.
	HighContrast bool `json:"highContrast"`
	// ScreenReader tells whether the interface says what has the focus.
	ScreenReader bool `json:"screenReader"`
	// StartupSound tells whether the sound signature plays at the start.
	StartupSound bool `json:"startupSound"`
	// AccessibilityImposed: which of these the policy imposes.
	AccessibilityImposed AccessibilityImposed `json:"accessibilityImposed"`
	// VoiceSpeed is how fast the screen reader speaks, in percent of the
	// natural pace of its voice.
	VoiceSpeed int `json:"voiceSpeed"`
	// Organization is supplied by the policy, or chosen locally when standalone.
	Organization         *policy.Organization `json:"organization"`
	OrganizationEditable bool                 `json:"organizationEditable"`
	// OrganizationSees is what the MDM of the organisation sees of this
	// computer, for « À propos »: "" without an MDM, "state" with one
	// (agentclient.Documents).
	OrganizationSees string `json:"organizationSees,omitempty"`
	// OrganizationLink is how the exchanges with that MDM go, nil without
	// one (mdm_link.go).
	OrganizationLink *agentclient.MDMLink `json:"organizationLink"`
	// OrganizationAssistance is where the request for assistance of the
	// person is, beside that link (assistance.go).
	OrganizationAssistance agentclient.Assistance `json:"organizationAssistance"`
	// PolicyCatalogs are the private catalogs the policy gives the person
	// open, without their tokens (policy_catalogs.go).
	PolicyCatalogs []PolicyCatalogView `json:"policyCatalogs"`
	// Admin is the administrator mode of osixia-atoll-agent (admin.go).
	Admin agentclient.Admin `json:"admin"`
	// Vault is the vault of the person (vault.go).
	Vault agentclient.Vault `json:"vault"`
	// Persons are the people of the computer; PersonsAddable, whether one
	// may be added here (our ISO).
	Persons        []agentclient.Person `json:"persons"`
	PersonsAddable bool                 `json:"personsAddable"`
	// AdminShown: the administrator mode of a computer without code is open,
	// the rules of the computer shown in the pages (ShowAdmin).
	AdminShown bool `json:"adminShown"`
	// Holdings tell who holds each function, the computer or its system VM
	// (ARCHITECTURE.md 11.6.5, holders.go).
	Holdings []agentclient.Holding `json:"holdings"`
	// Firmware is what osixia-atoll-agent read of the protections of the
	// firmware (ARCHITECTURE.md 11.1.3), shown to the administrator; nil
	// before it said them.
	Firmware *agentclient.Firmware `json:"firmware"`
	// ReducedProtection is the badge of the bars, in the header of the full
	// window too, from the same rule (reducedProtection).
	ReducedProtection bool `json:"reducedProtection"`
	// UnsupportedLinux: in an added session, this version of Atoll does not
	// declare the distribution of the Linux (ARCHITECTURE.md 13.3), said in
	// the state of the computer, « À propos ».
	UnsupportedLinux bool `json:"unsupportedLinux,omitempty"`
	// Problem is the first thing that goes wrong, which the banner of
	// À propos says and, grave, the bars mark (problem.go); nil when all
	// goes well.
	Problem *about.Problem `json:"problem"`
	// Returning is the Bluetooth keyboard or mouse on its way back, in the
	// header of the full window as in the bars.
	Returning *bar.Returning `json:"returning,omitempty"`
	// PublicName is the name of the computer, which the network and
	// Bluetooth see, empty for the neutral one (organization.go).
	PublicName string `json:"publicName"`
	// CanLogout tells that the interface is the session of this computer, which
	// ends with it (ui/deploy/session), or the development session, whose
	// labwc Logout ends; never on our ISO, where a session that ends restarts
	// the computer (ARCHITECTURE.md 11.1.2).
	CanLogout bool `json:"canLogout"`
	// Screens carry the bars, numbered from left to right: the screens
	// of the compositor.
	Screens []bar.Mark `json:"screens"`
	// EnvironmentColors are the colours of the environments, as in the bars.
	EnvironmentColors map[string]string `json:"environmentColors"`
	// Environments lists the environments with the state of their VM.
	Environments []environments.Status `json:"environments"`
	// EnvironmentScreens gives the host screens of each environment, by
	// identifier, its primary screen first; empty without bars.
	EnvironmentScreens map[string][]string `json:"environmentScreens"`
	// EnvironmentAudio gives the sound of the host each environment gets, by
	// identifier.
	EnvironmentAudio map[string]preferences.Audio `json:"environmentAudio"`
	// EnvironmentBackups gives the automatic backups of each islet that may
	// save itself, BackupsImposed which part of them the policy imposes, and
	// LastBackups the date of the last backup of each, in milliseconds, 0
	// for none (autobackups.go).
	EnvironmentBackups map[string]policy.AutomaticBackups `json:"environmentBackups"`
	BackupsImposed     map[string]policy.BackupsImposed   `json:"backupsImposed"`
	LastBackups        map[string]int64                   `json:"lastBackups"`
	// EnvironmentPeripherals gives the buses each environment may receive
	// devices from, by identifier.
	EnvironmentPeripherals map[string]preferences.Peripherals `json:"environmentPeripherals"`
	// EnvironmentNetwork tells, by identifier, whether each environment has
	// its network.
	EnvironmentNetwork map[string]bool `json:"environmentNetwork"`
	// RequiredIslets are the islets the policy requires that are not here
	// yet, as they arrive; RequiredHere, those here, which may not be
	// removed.
	RequiredIslets []RequiredIslet `json:"requiredIslets"`
	RequiredHere   []string        `json:"requiredHere"`
	// WithdrawnIslets are those the policy refuses or no longer imposes and has
	// erased, under way or done, until the person has seen it (withdrawn.go).
	WithdrawnIslets []WithdrawnIslet `json:"withdrawnIslets"`
	// CopyRefused are the islets the policy keeps from being copied, by
	// identifier.
	CopyRefused []string `json:"copyRefused"`
	// ResetRefused and RemovalRefused are those the policy or their file
	// keeps from being reset, and from being removed.
	ResetRefused   []string `json:"resetRefused"`
	RemovalRefused []string `json:"removalRefused"`
	// IsletPolicies tell, by identifier, what the policy imposes on each
	// islet, for the locks of its page (islet_policy.go).
	IsletPolicies map[string]IsletPolicy `json:"isletPolicies"`
	// IsletChangesRefused tells that the policy keeps islets and catalogs
	// from being added or removed (isletChanges).
	IsletChangesRefused bool `json:"isletChangesRefused"`
	// IsletCopiesRefused tells that the policy keeps every islet from being
	// copied (isletCopies).
	IsletCopiesRefused bool `json:"isletCopiesRefused"`
	// IsletResetsRefused and IsletRemovalsRefused tell that the policy keeps
	// every islet from being reset, or removed (isletResets, isletRemovals).
	IsletResetsRefused   bool `json:"isletResetsRefused"`
	IsletRemovalsRefused bool `json:"isletRemovalsRefused"`
	// EnvironmentMultiScreen tells, by identifier, whether each environment
	// may show on several screens, and EnvironmentMaxScreens the most
	// screens its VM shows, 0 for those of the host.
	EnvironmentMultiScreen map[string]bool `json:"environmentMultiScreen"`
	EnvironmentMaxScreens  map[string]int  `json:"environmentMaxScreens"`
	// EnvironmentGroups gives the archipelago of each environment, by
	// identifier (policy.ValidArchipelago); Groups are the archipelagos
	// there are, those of the islets and those the policy gives.
	EnvironmentGroups map[string]string `json:"environmentGroups"`
	Groups            []string          `json:"groups"`
	// GroupReleases gives, by group, what happens to its environments in
	// memory when one of another group starts.
	GroupReleases map[string]string `json:"groupReleases"`
	// GroupNames gives the name of each group.
	GroupNames map[string]string `json:"groupNames"`
	// GroupPolicies is what the policy fixes of each group it names;
	// GroupImposed, the environments whose group it fixes (ARCHITECTURE.md
	// 12.11).
	GroupPolicies    map[string]GroupPolicy `json:"groupPolicies"`
	GroupImposed     []string               `json:"groupImposed"`
	HomeOrder        preferences.HomeOrder  `json:"homeOrder"`
	HomeOrderImposed HomeOrderImposed       `json:"homeOrderImposed"`
	// StationRules are the rules of the person for every environment, and
	// EnvironmentRules for each one, by identifier; HardenedKinds are the
	// kinds a rule can name.
	StationRules settings.Rules `json:"stationRules"`
	// DevicePolicy are those of the policy, for every environment.
	DevicePolicy settings.Rules `json:"devicePolicy"`
	// Isolation is, by group, the isolation the policy imposes: true apart,
	// false on the computer; a group absent is free.
	Isolation map[string]bool `json:"isolation"`
	// BluetoothBeforeOpening tells whether the computer lets the Bluetooth
	// keyboards and mice in before a session opens.
	BluetoothBeforeOpening bool `json:"bluetoothBeforeOpening"`
	// StartAccessibility is that of the window of the start, nil before
	// osixia-atoll-agent said it.
	StartAccessibility *StartAccessibility `json:"startAccessibility"`
	// OrganizationBackground is whether the organisation gives a picture,
	// and whether each person may choose hers.
	OrganizationBackground OrganizationBackground    `json:"organizationBackground"`
	EnvironmentRules       map[string]settings.Rules `json:"environmentRules"`
	HardenedKinds          []string                  `json:"hardenedKinds"`
	// EnvironmentBackground tells, by identifier, whether each environment
	// keeps running once no screen shows it, within the policy.
	EnvironmentBackground map[string]bool `json:"environmentBackground"`
	// EnvironmentVirtualization tells, by identifier, whether each
	// environment may start its own VMs from its next start, within the
	// policy (ARCHITECTURE.md 8.5).
	EnvironmentVirtualization map[string]bool `json:"environmentVirtualization"`
	// EnvironmentSecureBoot tells, by identifier, whether each Linux
	// environment starts under Secure Boot from its next start, within the
	// policy (ARCHITECTURE.md 8.5, 11.1).
	EnvironmentSecureBoot map[string]bool `json:"environmentSecureBoot"`
	// IsletGraphics3D is the imposed value for all supported islets, or empty.
	IsletGraphics3D string `json:"isletGraphics3d"`
	// IsletSecureBootRequired tells that the policy starts every Linux
	// islet under Secure Boot (isletSecureBoot).
	IsletSecureBootRequired bool `json:"isletSecureBootRequired"`
	// Passthrough is true when the USB and Bluetooth audio devices really go
	// to the VMs.
	Passthrough bool `json:"passthrough"`
	// RememberedDocks are the docks lent without question, plugged in or not
	// (ARCHITECTURE.md 11.6.1): the page Protection forgets them.
	RememberedDocks []RememberedDock `json:"rememberedDocks"`
	DockSetting     *DockSetting     `json:"dockSetting,omitempty"`
	// RetainedInputs are the keyboards and mice the person retained
	// (ARCHITECTURE.md 2.1): the page Clavier et souris forgets them.
	RetainedInputs []RetainedInput `json:"retainedInputs"`
}

// App holds the backend lifecycle. It is not bound to JavaScript; only API is.
type App struct {
	// GroupSecondaryWindows shares a Wails process between the three windows
	// of each output; the primary API stays in its own process.
	GroupSecondaryWindows bool
	// assistance spaces the requests for assistance (assistance.go).
	assistance assistanceRequests
	Audio      *audio.Service
	Agent      *agentclient.Client
	// adminShown: the administrator mode without code is open (ShowAdmin).
	adminShown atomic.Bool
	// exit replaces the end of the application, in tests.
	exit func()
	// documents are the policy that applies and the configurations of the
	// computer and of its organisation, as osixia-atoll-agent gave them
	// (policy.go), policyKnown once it did.
	policyMu       sync.Mutex
	policyTransfer desktopTransfer
	documents      agentclient.Documents
	policyKnown    bool
	// policyBackground is the fetch of the picture of the policy under way
	// (background.go); policyBackgroundFailed, the print that failed last and
	// when, tried again at most once a minute.
	policyBackground       sync.Mutex
	policyBackgroundFailed string
	policyBackgroundAt     time.Time
	// Islets are the islets imported on this computer, nil where none can be
	// added.
	Islets      *islets.Store
	Catalogs    *catalogs.Catalogs
	isletImport isletImport
	// micUsers are the islets the interface was last told take the microphone.
	micUsers microphoneUsers
	// required follows the islets the policy requires (required.go).
	required requiredIslets
	// withdrawn keeps the names of the islets the policy had erased.
	withdrawn withdrawnNames
	// backupDates keeps the date of the last backup of each islet (autobackups.go).
	backupDates backupDates
	// Settings is the network and peripheral backend: the host itself.
	Settings settings.Backend
	// Power follows the host power.
	Power       *power.Service
	Pointer     *pointer.Service
	Keyboard    *keyboard.Service
	Display     *display.Service
	Station     station.Service
	Preferences *preferences.Store
	Gateway     *gatewayclient.Client
	// Files follows the offers of the islets to send files to another one;
	// nil without osixia-atoll-agent.
	Files             *filesend.Coordinator
	filePresentations map[string]*filePresentation
	// Bars serves the Osixia Atoll bars; they are drawn only under labwc.
	Bars           *bar.Server
	creationCancel context.CancelFunc
	// questionOpen tells that a question is open over the full interface
	// (ShowQuestion).
	questionOpen bool
	// creationGroup is the archipelago the creation tool was last opened from.
	creationGroup string
	// Environments drives the VMs and shows them on their screens.
	Environments *environments.Manager
	// Sound mutes on the host the sound the VMs may not have; nil without
	// VMs.
	Sound *environments.Sound
	// Portal opens the page of a captive portal in its VM.
	Portal *environments.Portal

	mu sync.Mutex
	// voice speaks for the screen reader, made when it is first turned on
	// (reader.go).
	voice *speech.Voice
	// isletUpdates are the new versions of the islets in their state of
	// base (islet_updates.go).
	isletUpdates isletUpdater
	// keyCatalog is the folder of a catalog on a key chosen by « Depuis une
	// clé… », nil without (catalog.go).
	keyCatalog     atomic.Pointer[catalogs.KeyDir]
	catalogPreview atomic.Pointer[catalogPreview]
	// Window is the window of the views, given by main before Wails runs.
	Window           Window
	ctx              context.Context
	lockPhase        string                   // the lock of the computer last followed (followLock)
	lidClosed        atomic.Bool              // the lid last followed (followLid)
	updateWaits      bool                     // an update refused for want of room waits (followRoom)
	roomPaused       []string                 // the islets paused for want of room last followed (followRoom)
	spaceDoor        spaceDoor                // the door on the space of the person (followSpace)
	batteryGuard     agentclient.BatteryGuard // the battery last followed (followBattery)
	lockWork         chan struct{}            // completion of the last queued lock transition
	lockOpenedFull   bool                     // the lock opened the full window, which the unlock closes
	ready            bool
	voiceEnhancement bool
	usbAudioWake     chan struct{}
	// waiting is the view asked before the page was loaded, shown once it is.
	waiting View
	// shutdowns counts the shutdowns asked and cancelled: a shutdown goes on
	// after closing the environments only if none came since.
	shutdowns uint64
	// stopLeaving cancels the closes a shutdown waits for, nil without.
	stopLeaving context.CancelFunc
	// leaving is the shutdown, restart or end of session under way, shown
	// on the whole screen (Leaving); nil otherwise.
	leaving *Leaving
	// returning tells that the restart under way goes back to the version
	// of the system before (system_return.go).
	returning atomic.Bool
	quitting  bool
	visible   bool
	view      View
	device    Device
	panel     string
	instances map[string]bool
	// latched are the elements of the computer only the report of À propos
	// reads, as it last found them (problem.go).
	latched atomic.Pointer[[]about.Component]
	// guestAgentWaits wakes those waiting for the guest agent of an instance (waitGuestAgent).
	guestAgentWaits map[string]chan struct{}
	labwcConfig     string
	// placeholders shows a placeholder environment under each bar, for
	// development without VMs.
	placeholders bool
	// blanked is closed by the page once it shows nothing, before the window
	// hides (see blank).
	blanked chan struct{}
	// measured is closed by the page once it has sent the height of the
	// compact view being opened (fitMini), before the window shows.
	measured chan struct{}
	// dismissed is the compact view a click elsewhere last closed, at
	// dismissedAt; shownAt is when the window last showed.
	dismissed   Device
	dismissedAt time.Time
	// keys: the next view shown was asked from the keyboard (Windows and
	// Escape, Alt and a digit): the page puts the focus in it at once.
	keys bool
	// dismissedFiles is the send whose view the loss of focus closed.
	dismissedFiles string
	// trialShown is the trial of protection whose confirmation was shown
	// last, so that it opens once (holders.go).
	trialShown string
	// inputHanded hands the keyboard and the mouse to osixia-atoll-agent once, on
	// our ISO (input.go).
	inputHanded sync.Once
	// libvirt is the engine of the islets, nil without libvirt.
	libvirt *environments.Libvirt
	shownAt time.Time
	// fitted holds the height each compact view last asked for, with
	// which it shows again.
	fitted map[Device]int
	// output is the screen whose bar was last clicked, where the views open.
	output string
	// present holds the devices connected at the last change of the
	// settings; one that appears after asksFrom asks where to use it
	// (askDevice).
	present  map[string]bool
	asksFrom time.Time
	// asking is the keyboard whose question the compact view shows, opened
	// by askDevice on askedOn: it follows the screen it belongs on while it
	// waits (followAsk).
	asking, askedOn string
	// identify lists the screens while they are identified.
	identify []bar.Mark
	// idleWarning darkens the screens by their veils before the lock by
	// inactivity.
	idleWarning bool
	// screens carry the bars, from left to right, with the primary one.
	screens []bar.Screen
	// launcher draws the windows of the screens once the bars start.
	launcher *bar.Launcher
	// follow serialises the changes of the screens.
	follow      sync.Mutex
	guestUpdate guestUpdateTracking
	// clipboardTransfer carries identifiers only, never clipboard contents.
	clipboardTransfer    *clipboardTransfer
	clipboardDestination string
	clipboardFailed      bool
	// filesSource is the islet whose send the view of the files shows: each
	// send has its icon in the bar and its own view.
	filesSource   string
	filesRevision uint64
	// Preserve the file progress window while its destination is mapped.
	filesTransition int
	// filesBack holds, by source, the screens its islet showed on before
	// « Afficher » put the destination of its send over it on output, the
	// screen of the view: « Revenir » gives them back (filesBackList).
	filesBack map[string]filesReturn
	// pending holds the screens chosen for the environments while the full
	// interface is open, applied once it closes: an environment shown again
	// on new screens would take the keyboard focus.
	pending environments.Layout
	// pendingAside are the environments the pending layout puts aside, their
	// screens unplugged (placeLost).
	pendingAside []string
}

// New wires the backend. gatewayPath is the guest gateway socket; labwcConfig
// is the configuration file of the labwc compositor the interface runs in,
// empty elsewhere; barSocket is where the Osixia Atoll bars connect. engine drives
// the VMs of the environments, and portal is the captive portal test
// of the policy.
func New(gatewayPath, labwcConfig, barSocket string, placeholders bool, engine environments.Engine, portal settings.PortalCheck) *App {
	a := &App{Audio: audio.New(), Preferences: preferences.Load(preferences.DefaultPath()), view: ViewMini, device: DeviceControl, panel: "home",
		instances: map[string]bool{}, labwcConfig: labwcConfig, placeholders: placeholders, usbAudioWake: make(chan struct{}, 1)}
	a.Gateway = &gatewayclient.Client{Path: gatewayPath, OnInstance: a.instance}
	a.Gateway.OnUpdate = a.guestUpdateCapability
	// The guest gateway that goes or comes back: the anomaly of the bars
	// and the banner of À propos follow it (problem.go).
	a.Gateway.OnConnected = func(bool) { a.publishAll(); a.emit("network:changed", false) }
	a.Bars = &bar.Server{Path: barSocket, OnOpen: a.openTarget}
	environments.ReserveMiB = func() int { return a.computer().MemoryReserveGiB() * 1024 }
	a.Environments = &environments.Manager{Engine: engine, KeepRunning: a.keepRunning, Group: a.environmentGroup, Release: func(group string) environments.Release { return environments.Release(a.groupRelease(group)) }, OnChange: func() {
		a.wakeClipboard()
		a.emit("environments:changed", nil)
		a.publishAll()
		go a.followAsk()
	}}
	// Paused for want of room, an islet waits for the person.
	a.Environments.Held = func(id string) bool {
		return a.Agent != nil && slices.Contains(a.Agent.StorageRoom().Paused, id)
	}
	a.Pointer = pointer.New(labwcConfig)
	a.Keyboard = keyboard.New(labwcConfig)
	a.followComputer()
	a.Display = display.New(labwcConfig)
	host := hostsettings.New()
	// A device goes back to the islet it last served after a restart too.
	host.RememberLast(a.Preferences.DeviceLast())
	host.KeepLast = func(identity, env string) {
		if err := a.Preferences.SetDeviceLast(identity, env); err != nil {
			log.Printf("preferences: device: %v", err)
		}
	}
	host.PortalCheck = portal
	a.Agent = &agentclient.Client{}
	a.Agent.OnRequiredRetry = a.retryRequired
	a.Agent.OnIsletWithdrawals = a.isletsWithdrawn
	a.Agent.OnSystemProgress = func() { a.emit("environments:changed", nil) }
	a.Agent.OnAgentRestarted = a.redeclareRequired
	a.Agent.OnPortalProbe = host.ProbeLimited
	// On our ISO, the copy of the screens at the computer is kept by
	// osixia-atoll-agent (ARCHITECTURE.md 2.1).
	display.SetComputerCopy(agentDisplays{a})
	host.AgentPortal = a.Agent.PortalCheck
	// The devices of the USB system VM are listed and given like those of
	// the host.
	host.USBVM = func() hostsettings.USBVM { return usbVM(a.Agent.USBVM()) }
	// The cards of the network system VM are read and changed through
	// the agent, NetworkManager of the host no longer seeing them.
	host.NetworkVM, host.Cards = a.Agent.NetworkVM, a.Agent
	host.HostWifi, host.Pairing = a.Agent.HostWifi, a.Agent
	// The Bluetooth of the Bluetooth system VM too, BlueZ of the host no
	// longer seeing its adapter.
	host.BluetoothVM, host.Radio = a.Agent.BluetoothVM, a.Agent
	a.Settings = host
	a.Portal = &environments.Portal{Policy: a.policy, OnClose: a.NetworkChanged, URL: portal.URL}
	a.Portal.Changed = a.NetworkChanged
	// Behind the agent, the portal VM goes out through its firewall VM.
	a.Portal.AgentURL = func() (string, bool) {
		check, agent := a.Agent.PortalCheck()
		return check.URL, agent
	}
	a.Portal.Tap = func() (string, bool) {
		if a.Agent == nil {
			return "", false
		}
		return a.Agent.Tap(agentclient.PortalEnvironment), true
	}
	a.Portal.Refused = func() bool { return a.Agent != nil && a.Agent.PortalRefused() }
	a.Portal.RefusedBy = func() string {
		rules := a.policy()
		if rules.PortalPagesAllowed() {
			return ""
		}
		return policy.SetBy(rules.Locked, "portalPages")
	}
	a.Power = power.New()
	a.Station = station.Host{}
	if a.Agent != nil {
		a.Station = agentStation{agent: a.Agent}
	}
	// With the VMs driven, the USB devices really go to them; a VM that
	// starts or stops changes where they are.
	if _, ok := engine.(*environments.Libvirt); ok {
		host.Passthrough = &environments.USB{Manager: a.Environments, Agent: a.Agent}
		a.Environments.OnChange = func() {
			a.emit("environments:changed", nil)
			a.publishAll()
			go host.Reconcile()
			go a.tellRunning()
			go a.followAsk()
			// An islet that starts gets its sink, one that stops loses it:
			// Sound has no timer of its own (set below).
			if a.Sound != nil {
				a.Sound.Wake()
			}
		}
	}
	a.loadIslets(engine)
	// The colours and icons chosen for the environments, or given by the
	// policy, come over those of the catalog.
	a.applyIsletAppearance()
	// Each environment receives the buses chosen in its page.
	_ = a.Settings.Harden(a.hardening())
	// The VMs of libvirt have their own sound streams on the host.
	if libvirt, ok := engine.(*environments.Libvirt); ok {
		libvirt.ScreensShown = a.Gateway.SetScreens
		// Each start gives the VM the memory and the processors of its page.
		libvirt.Allot = a.allot
		libvirt.Virtualization = a.Preferences.EnvironmentVirtualization
		libvirt.SecureBoot = a.Preferences.EnvironmentSecureBoot
		libvirt.Graphics3D = a.Preferences.EnvironmentGraphics3D
		libvirt.ScreenPlaces = func() map[string]int {
			screens, err := a.barScreens()
			if err != nil {
				log.Printf("environments: screens: %v", err)
				return nil
			}
			places := make(map[string]int, len(screens))
			for _, s := range screens {
				places[s.Name] = s.X
			}
			return places
		}
		libvirt.Capture = &capture.Manager{}
		libvirt.Capture.Available = func() bool { return a.Audio.RoutingGraph().Ready }
		if a.Agent != nil {
			libvirt.Capture.Decide = a.Agent.SetCapture
			// Each response of the agent carries its decision: the gates
			// follow it, without asking it again.
			a.Agent.OnCapture = libvirt.Capture.Decided
			// The islets are piloted by the agent, which tells their
			// lifecycle events: their states are read again.
			a.Agent.OnManagedIslets = libvirt.ManagedChanged
			a.Agent.OnManagedMemoryKill = func(id string) {
				if e, ok := environments.Find(id); ok {
					go a.emit("environments:memory-kill", e.Name)
				}
			}
		}
		a.Sound = &environments.Sound{Manager: a.Environments, Allowed: func(id string) (bool, bool) {
			sound := a.environmentAudio(id)
			return sound.Output, sound.Input
		}, Capture: libvirt.Capture, Speakers: &speaker.Gates{}, Graph: a.Audio.RoutingGraph,
			OutputFailed: func() { a.emit("audio:output-failed", nil) }, UsageChanged: func() {
				if a.Bars != nil {
					a.publishAll()
				}
				a.microphoneChanged()
			}}
		a.Audio.GraphChanged = a.Sound.Wake
	}
	a.wireFiles()
	return a
}

// power returns the host power.
func (a *App) power() power.State { return a.Power.Current() }

// NetworkChanged refreshes the interface and the bars.
func (a *App) NetworkChanged() { a.networkChanged(false) }

func (a *App) networkChanged(lockChanged bool) {
	a.tellOnline()
	// The page of a captive portal closes once the portal lets the station
	// through.
	if a.Portal != nil && !a.Settings.Snapshot().Portal.Detected {
		if a.Portal.IsOpen() {
			go a.Portal.Close()
		}
		a.Portal.Forget()
	}
	a.emit("network:changed", lockChanged)
	a.publishAll()
	a.askDevice()
}

// setPortalOpen opens the page of the captive portal in its VM, on the
// screen of the view, or closes it (ARCHITECTURE.md 9.4). The page opens
// only on a portal NetworkManager detected; the interface hides so that it
// shows. The agent follows connectivity while the page is open.
func (a *App) setPortalOpen(open bool) error {
	if !open {
		a.Portal.Close()
		return nil
	}
	portal := a.Settings.Snapshot().Portal
	if !portal.Detected {
		return errors.New("Aucune connexion au réseau n’est demandée.")
	}
	a.mu.Lock()
	output, visible := a.viewOutput(), a.visible
	width, height := bar.PortalWidth, bar.PortalHeight+bar.PortalBanner
	screen := a.viewScreen()
	if screen.Name != "" {
		width, height = bar.PortalSize(screen)
	}
	a.mu.Unlock()
	if err := a.Portal.Open(portal.Network, bar.PortalTitle(output), width, height, screen.Zoom()); err != nil {

		return err
	}
	if visible {
		a.hide()
	}
	a.publishAll()
	return nil
}

// layout gives each environment its host screens (ARCHITECTURE.md 10.2), its
// primary screen first: those chosen for it that are on, else all of them,
// the primary screen of the host first; at most its limit of them, when it
// has one (screenLimits). lost lists the environments whose chosen screens
// are all unplugged, which placeLost places when they are shown.
func layout(screens []bar.Screen, chosen map[string][]string, limits map[string]int) (l environments.Layout, lost []string) {
	all := bar.Order(screens)
	l = environments.Layout{}
	for _, e := range environments.List() {
		var on []string
		for _, output := range chosen[e.ID] {
			if slices.Contains(all, output) {
				on = append(on, output)
			}
		}
		if len(on) == 0 {
			if len(chosen[e.ID]) > 0 {
				lost = append(lost, e.ID)
			}
			on = all
		}
		if n := limits[e.ID]; n > 0 && len(on) > n {
			on = on[:n]
		}
		l[e.ID] = on
	}
	return l, lost
}

// placeLost places the environments shown whose screens were all unplugged
// (lost), rather than over the others, whose screens do not change: each
// takes a free screen, in the order of the screens, or none and is put aside
// (aside, SetLayoutAside).
func placeLost(l environments.Layout, all, lost, shown []string) (aside []string) {
	taken := map[string]bool{}
	for _, id := range shown {
		if !slices.Contains(lost, id) {
			for _, output := range l[id] {
				taken[output] = true
			}
		}
	}
	for _, id := range shown {
		if !slices.Contains(lost, id) {
			continue
		}
		i := slices.IndexFunc(all, func(output string) bool { return !taken[output] })
		if i < 0 {
			l[id] = nil
			aside = append(aside, id)
			continue
		}
		l[id] = []string{all[i]}
		taken[all[i]] = true
	}
	return aside
}

// shownIDs lists the environments shown.
func (a *App) shownIDs() []string {
	var ids []string
	for _, s := range a.Environments.Statuses() {
		if s.Shown {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// restoreUnplugged shows again the environments put aside because their
// screens were unplugged, once one of the screens chosen for them is back,
// unless another environment is shown there now or one of another group is
// in memory, which it would release.
func (a *App) restoreUnplugged() {
	a.mu.Lock()
	ctx, plugged := a.ctx, slices.Clone(a.screens)
	a.mu.Unlock()
	statuses := a.Environments.Statuses()
	chosen := a.chosenScreens(plugged)
	for _, s := range statuses {
		if !s.Unplugged {
			continue
		}
		screens := a.Environments.Screens(s.ID)
		back := slices.ContainsFunc(screens, func(o string) bool { return slices.Contains(chosen[s.ID], o) })
		blocked := slices.ContainsFunc(statuses, func(o environments.Status) bool {
			if o.ID == s.ID {
				return false
			}
			taken := o.Shown && slices.ContainsFunc(a.Environments.Screens(o.ID), func(out string) bool { return slices.Contains(screens, out) })
			other := (o.State == environments.StateRunning || o.State == environments.StatePaused) && !a.canOpenTogether([]string{o.ID, s.ID})
			return taken || other
		})
		if !back || blocked {
			continue
		}
		go func(id string) {
			end, err := a.Environments.Begin(id, environments.OperationOpening, screens)
			if err != nil {
				return
			}
			defer end()
			if err = a.prepare(ctx, id); err == nil {
				err = a.Environments.Show(ctx, id)
			}
			if err != nil {
				log.Printf("environments: %s back on its screens: %v", id, err)
			}
		}(s.ID)
	}
}

// screenLimits gives the most screens of each environment: one when it may
// not show on several, else those its VM shows; 0, those of the host.
func (a *App) screenLimits() map[string]int {
	limits := map[string]int{}
	for _, e := range environments.List() {
		limits[e.ID] = e.Screens
		if !a.multiScreen(e.ID) {
			limits[e.ID] = 1
		}
	}
	return limits
}

// useEnvironment shows an environment on its screens: its VM starts or
// resumes, the interface hides so that it shows, then the environment shown
// before follows the background behaviour.
func (a *App) useEnvironment(id string) error {
	sunrise := a.sunrise(id)
	end, err := a.Environments.Begin(id, environments.OperationOpening, a.Environments.Screens(id))
	if err != nil {
		return err
	}
	defer end()
	return a.openEnvironment(id, sunrise)
}

// openEnvironment starts or resumes an environment and shows it on its
// screens, the interface closing over it, within an operation (Begin).
// Opened from the home page, the interface stays until the sun of its islet,
// rising since sunrise, is up (sunriseDelay).
func (a *App) openEnvironment(id string, sunrise time.Time) error {
	a.mu.Lock()
	ctx, locked := a.ctx, a.lockPhase != ""
	a.mu.Unlock()
	// Locked, nothing opens until the code of unlocking (ARCHITECTURE.md
	// 11.1.3).
	if locked {
		return errLocked
	}
	if err := a.prepare(ctx, id); err != nil {
		return err
	}
	a.mu.Lock()
	visible, home := a.visible, a.visible && a.view == ViewFull && a.panel == "home"
	a.mu.Unlock()
	if wait := sunriseDelay - time.Since(sunrise); home && wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	if visible {
		a.mu.Lock()
		clipboard := a.device == DeviceClipboard && a.view == ViewMini && a.clipboardDestination == id
		a.mu.Unlock()
		if clipboard {
			return a.showFilesDestination(ctx, id)
		}
		for _, offer := range a.fileOffers() {
			// « Revenir »: the source comes back under the view of its send.
			if offer.Source == id {
				a.mu.Lock()
				keep := a.visible && a.view == ViewMini && a.device == DeviceFiles && a.filesSource == id
				a.mu.Unlock()
				if keep {
					return a.showFilesDestination(ctx, id)
				}
			}
			if offer.Destination == id && offer.Outcome == filesend.Sent {
				a.mu.Lock()
				result := a.visible && a.view == ViewMini && a.device == DeviceFiles && a.filesSource == offer.Source
				a.mu.Unlock()
				if result {
					if err := a.showFilesDestination(ctx, id); err != nil {
						return err
					}
					// « Ouvrir » ends the view of the result, as its « Fermer ».
					a.hide()
					a.Files.Dismiss(offer.Source)
					return nil
				}
			}
			if offer.Opening == id {
				a.mu.Lock()
				keep := a.visible && a.view == ViewMini && a.device == DeviceFiles && a.filesSource == offer.Source
				a.mu.Unlock()
				if keep {
					return a.showFilesDestination(ctx, id)
				}
				break
			}
		}
		a.hide()
	}
	return a.Environments.Show(ctx, id)
}

// controlEnvironment pauses, puts in standby or stops an environment, as its
// group would release it. The last one shown gone, nothing opens in its
// place: the screens show their background.
func (a *App) controlEnvironment(id, action string) error {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	return a.controlEnvironmentUnder(ctx, id, action)
}

// controlEnvironmentUnder is controlEnvironment, a clean stop waiting until
// the islet is off or ctx ends (a shutdown cancelled).
func (a *App) controlEnvironmentUnder(ctx context.Context, id, action string) error {
	kind := environments.OperationReleasing
	if environments.Release(action) == environments.ReleaseStop {
		kind = environments.OperationClosing
	}
	end, err := a.Environments.Begin(id, kind, nil)
	if err != nil {
		return err
	}
	defer end()
	return a.Environments.Control(ctx, id, environments.Release(action))
}

// forceCloseEnvironment stops an environment at once, said stuck while its
// close waits, or after a close it did not follow: its unsaved work is lost,
// which the interface asks first. The close waiting sees it off and ends,
// and what waited for it goes on: a backup, an update, the opening of an
// islet of another archipelago (ARCHITECTURE.md 11.1.2).
func (a *App) forceCloseEnvironment(id string) error {
	end, err := a.Environments.Begin(id, environments.OperationClosing, nil)
	if err != nil {
		kind, _, _ := a.Environments.Operation(id)
		stuck := slices.ContainsFunc(a.Environments.Statuses(), func(s environments.Status) bool { return s.ID == id && s.Stuck })
		if kind != environments.OperationClosing && !stuck {
			return err
		}
		end = func() {}
	}
	defer end()
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	return a.Environments.Kill(ctx, id)
}

// closeAll closes every environment open, all at once, each as its own close
// does; force stops at once those still on after a close they did not
// follow. Closed by the shutdown of the computer instead, their QEMU would
// be stopped as pulling their plug, after the 30 s logind waits for libvirt.
func (a *App) closeAll(ctx context.Context, force bool) error {
	var wg sync.WaitGroup
	statuses := a.Environments.Statuses()
	errs := make(chan error, len(statuses))
	for _, s := range statuses {
		if s.State != environments.StateRunning && s.State != environments.StatePaused && s.State != environments.StateSaved {
			continue
		}
		wg.Go(func() {
			if force && s.Stuck {
				errs <- a.forceCloseEnvironment(s.ID)
			} else {
				errs <- a.controlEnvironmentUnder(ctx, s.ID, string(environments.ReleaseStop))
			}
		})
	}
	wg.Wait()
	close(errs)
	var all []error
	for err := range errs {
		if err != nil {
			all = append(all, err)
		}
	}
	return errors.Join(all...)
}

// homeIfNothingShown opens the full interface on its home page, on output,
// at startup when no environment opened: the screens would show nothing but
// their bars. Already open in full, it stays where it is; a question asked
// alone, such as turning off, stays too.
func (a *App) homeIfNothingShown(output string) {
	if _, ok := a.Environments.Shown(); ok {
		return
	}
	a.mu.Lock()
	if a.visible && (a.view == ViewFull || a.view == ViewDialog) {
		a.mu.Unlock()
		return
	}
	if output != "" {
		a.output = output
	}
	a.panel = "home"
	a.mu.Unlock()
	a.show(ViewFull)
}

// useEnvironmentHere shows an environment on the screen of the view, chosen
// from its bar (ARCHITECTURE.md 10.7): the screens change for good, as if
// chosen on the pages of the environments (assignScreen). Its VM starts or
// resumes first, so that a failure changes nothing.
func (a *App) useEnvironmentHere(id string) error {
	a.mu.Lock()
	output := a.viewOutput()
	a.mu.Unlock()
	return a.useEnvironmentOn(id, output, false)
}

// useEnvironmentHereOnly shows an environment on the screen of the view
// alone, moved from the screens it shows on (« Afficher ici seulement »):
// the others shown there leave it and keep their other screens; on their
// last one, they stay as they are, and it covers them (assignScreens).
func (a *App) useEnvironmentHereOnly(id string) error {
	a.mu.Lock()
	output := a.viewOutput()
	a.mu.Unlock()
	if output == "" {
		return errors.New("Écrans indisponibles.")
	}
	return a.useEnvironmentOn(id, output, true)
}

// useEnvironmentOn shows an environment on a screen of the host, as
// useEnvironmentHere does on that of the view: chosen from the home page when
// the screen of the view is taken. Without screen, it shows on its own.
// Only, it takes that screen alone (useEnvironmentHereOnly).
func (a *App) useEnvironmentOn(id, output string, only bool) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	a.mu.Lock()
	ctx := a.ctx
	known := slices.ContainsFunc(a.screens, func(s bar.Screen) bool { return s.Name == output })
	a.mu.Unlock()
	if output == "" {
		return a.useEnvironment(id)
	}
	if !known {
		return errors.New("Cet écran n’est plus branché.")
	}
	sunrise := a.sunrise(id)
	end, err := a.Environments.Begin(id, environments.OperationOpening, []string{output})
	if err != nil {
		return err
	}
	defer end()
	if err := a.prepare(ctx, id); err != nil {
		return err
	}
	shown := map[string][]string{}
	for _, s := range a.Environments.Statuses() {
		if s.Shown {
			shown[s.ID] = a.Environments.Screens(s.ID)
		}
	}
	// On as many screens as its VM shows, it moves rather than extends.
	limit := a.screenLimits()[id]
	single := limit == 1 || limit > 0 && len(shown[id]) >= limit
	changes := assignScreen(id, output, single, shown)
	if only {
		changes = assignScreens(id, []string{output}, shown)
	}
	if err := a.setScreens(changes); err != nil {
		return err
	}
	return a.openEnvironment(id, sunrise)
}

// useEnvironmentEverywhere shows an environment on every screen, as many as
// its VM shows (allScreens): the screen of the view first, which takes its
// bar. The others shown there leave those screens and keep the rest; on
// their last one, they stay as they are, and it covers them.
func (a *App) useEnvironmentEverywhere(id string) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	a.mu.Lock()
	ctx := a.ctx
	outputs := allScreens(a.screens, a.viewOutput(), a.screenLimits()[id])
	a.mu.Unlock()
	if len(outputs) == 0 {
		return errors.New("Écrans indisponibles.")
	}
	return a.useEnvironmentOnScreens(ctx, id, outputs)
}

// useEnvironmentOnScreens shows an environment on outputs, the first taking
// its bar: the others shown there leave those screens and keep the rest; on
// their last one, they stay as they are, and it covers them.
func (a *App) useEnvironmentOnScreens(ctx context.Context, id string, outputs []string) error {
	sunrise := a.sunrise(id)
	end, err := a.Environments.Begin(id, environments.OperationOpening, outputs)
	if err != nil {
		return err
	}
	defer end()
	if err := a.prepare(ctx, id); err != nil {
		return err
	}
	shown := map[string][]string{}
	for _, s := range a.Environments.Statuses() {
		if s.Shown {
			shown[s.ID] = a.Environments.Screens(s.ID)
		}
	}
	if err := a.setScreens(assignScreens(id, outputs, shown)); err != nil {
		return err
	}
	return a.openEnvironment(id, sunrise)
}

// allScreens orders the screens for an environment shown on all of them:
// first (that of the view), then the others in their order, at most limit
// when its VM has a limit.
func allScreens(screens []bar.Screen, first string, limit int) []string {
	order := bar.Order(screens)
	outputs := []string{}
	if slices.Contains(order, first) {
		outputs = append(outputs, first)
	}
	for _, o := range order {
		if o != first {
			outputs = append(outputs, o)
		}
	}
	if limit > 0 && len(outputs) > limit {
		outputs = outputs[:limit]
	}
	return outputs
}

// assignScreens gives outputs to the environment id; the other
// environments shown there leave them and keep their other screens, as
// assignScreen does for one screen.
func assignScreens(id string, outputs []string, shown map[string][]string) map[string][]string {
	changes := map[string][]string{id: slices.Clone(outputs)}
	for other, screens := range shown {
		if other == id {
			continue
		}
		rest := slices.DeleteFunc(slices.Clone(screens), func(s string) bool { return slices.Contains(outputs, s) })
		if len(rest) > 0 && len(rest) < len(screens) {
			changes[other] = rest
		}
	}
	return changes
}

// sunriseDelay lets the sun of an islet rise on its home card, in 1 s
// (styles.css), and shine a moment before the interface hides.
const sunriseDelay = 1300 * time.Millisecond

// sunrise is when the sun of the islet of an environment starts to rise on
// its home card: now, or long ago for an environment already running.
func (a *App) sunrise(id string) time.Time {
	if slices.ContainsFunc(a.Environments.Statuses(), func(s environments.Status) bool { return s.ID == id && s.State == environments.StateRunning }) {
		return time.Time{}
	}
	return time.Now()
}

// assignScreen gives output to the environment id, from the screens of the
// environments shown: shown, id keeps its screens and adds output, unless it
// shows on one screen only (single), when it moves there; else it takes
// output alone. The other environments shown there leave it and keep
// their other screens; on their last screen, they stay as they are, and id
// covers them when shown. It returns the screens that change.
func assignScreen(id, output string, single bool, shown map[string][]string) map[string][]string {
	changes := map[string][]string{id: {output}}
	screens, ok := shown[id]
	switch {
	case single:
		// Shown on another screen, it moves there.
		if ok && slices.Equal(screens, []string{output}) {
			delete(changes, id)
		}
	case ok && !slices.Contains(screens, output):
		changes[id] = append(slices.Clone(screens), output)
	case ok:
		delete(changes, id)
	}
	for other, screens := range shown {
		if other != id && slices.Contains(screens, output) && len(screens) > 1 {
			changes[other] = slices.DeleteFunc(slices.Clone(screens), func(s string) bool { return s == output })
		}
	}
	return changes
}

// prepare starts or resumes the VM of an environment with the network chosen
// for it, whose definition may have changed since. An environment without
// network never starts with it. The environments in memory of other groups
// are released first, as their group says.
func (a *App) prepare(ctx context.Context, id string) error {
	if engine, ok := a.Environments.Engine.(*environments.Libvirt); ok {
		if err := engine.PrepareCapture(ctx, id); err != nil {
			return err
		}
	}
	if err := a.Environments.Isolate(ctx, id); err != nil {
		return err
	}
	a.keepCut(ctx, id)
	on := a.environmentNetwork(id)
	if err := a.Environments.SetNetwork(ctx, id, on); err != nil {
		if !on {
			return err
		}
		log.Printf("environments: %s: %v", id, err)
	}
	return a.Environments.Prepare(ctx, id)
}

// Startup starts the audio monitor, the gateway connection, the environments
// and, under labwc, the Osixia Atoll bars.
func (a *App) Startup(ctx context.Context) {
	go a.serveCreation(ctx)
	a.mu.Lock()
	a.ctx = ctx
	a.asksFrom = time.Now().Add(settleDelay)
	a.mu.Unlock()
	// The window starts hidden in the compact view, sized by the options in
	// main. applyView must not run here: Startup runs on the GTK main loop and
	// applyView waits for that loop.
	go a.Settings.Run(ctx, a.NetworkChanged)
	// The airplane mode lasts after a restart: once the settings read the
	// radios, those it keeps off are turned off again.
	go func() {
		select {
		case <-ctx.Done():
		case <-time.After(settleDelay):
			a.keepAirplane()
		}
	}()
	if a.Agent != nil {
		// This interface runs the Osixia Atoll session: osixia-atoll-agent may then
		// give the functions confirmed to their VMs (ARCHITECTURE.md 11.6.5).
		// Before any exchange with the agent, which reads it.
		go a.Agent.ClaimSession(ctx)
		go a.Agent.Run(ctx, func(devices bool) {
			lockChanged := a.followLock()
			a.followRoom()
			a.followIdle()
			a.followLid()
			a.followSpace()
			a.followBattery()
			a.followPolicy()
			a.tellArchipelagos()
			a.followInput()
			a.followTrial()
			a.filesFollow()
			// A page open when the policy comes to refuse it closes: its
			// VM reaches nothing any more.
			if a.Portal != nil && a.Portal.IsRefused() {
				a.Portal.Close()
			}
			a.networkChanged(lockChanged)
			if !devices {
				return
			}
			if a.Sound != nil {
				a.Sound.Wake()
			}
			// The devices of the USB and Bluetooth VMs, the code typed on a
			// keyboard of the USB VM included: read without polling.
			if host, ok := a.Settings.(interface{ WakeUSB() }); ok {
				host.WakeUSB()
			}
			// A sound card of the USB or Bluetooth VM came or went.
			select {
			case a.usbAudioWake <- struct{}{}:
			default:
			}
		})
		go a.runUSBAudio(ctx)
	}
	go a.Audio.Run(ctx, func(update audio.Update) {
		a.emit("audio:changed", update)
		a.publishAll()
	})
	if a.Power != nil {
		go a.Power.Run(ctx, func() {
			a.emit("power:changed", nil)
			a.publishAll()
		})
	}
	if a.Pointer != nil {
		go a.Pointer.Run(ctx, func() { a.emit("pointer:changed", nil) })
	}
	go a.Display.Run(ctx, func() {
		a.emit("display:changed", nil)
		a.followScreens()
	})
	go a.Gateway.Run(ctx)
	go a.Environments.Run(ctx)
	go a.followIsletUpdates(ctx)
	if a.Sound != nil {
		go a.Sound.Run(ctx)
		if a.Sound.Capture != nil {
			go a.Sound.Capture.Run(ctx)
		}
	}
	if a.labwcConfig != "" && a.Bars.Path != "" && labwc.Running() {
		a.publishAll()
		go func() {
			if err := a.Bars.Run(ctx); err != nil {
				log.Printf("bars: %v", err)
			}
		}()
		// Startup runs on the GTK main loop: the screens are read beside it.
		go func() {
			lid := a.lidClosed.Load()
			screens, err := a.barScreens()
			if err == nil {
				a.mu.Lock()
				a.screens = screens
				a.mu.Unlock()
				a.publishAll()
				l, _ := layout(screens, a.chosenScreens(screens), a.screenLimits())
				launcher := &bar.Launcher{RC: a.labwcConfig, Socket: a.Bars.Path, Placeholders: a.placeholders, Grouped: a.GroupSecondaryWindows}
				err = launcher.Start(ctx, screens, l)
				if err == nil {
					a.mu.Lock()
					a.launcher = launcher
					a.mu.Unlock()
					// The rules are in place: the environments can show.
					err = a.Environments.SetLayout(ctx, l)
					a.restore(ctx)
					// Told meanwhile, the lid was not followed without launcher.
					if a.lidClosed.Load() != lid {
						a.followScreens()
					}
				}
			}
			if err != nil {
				log.Printf("bars: %v", err)
			}
		}()
	}
}

// DomReady marks the interface as able to receive events, and shows the view
// asked before: off the GTK main loop, which show waits for.
func (a *App) DomReady(ctx context.Context) {
	a.mu.Lock()
	if a.ready {
		a.mu.Unlock()
		return
	}
	a.ready = true
	waiting := a.waiting
	a.waiting = ""
	a.mu.Unlock()
	// Osixia Atoll is ready, an islet on the screen or not: its sound
	// signature, once, as the interface starts with the computer, the screen
	// reader on or not, silent there while an islet has the keys; the
	// person may silence it (ARCHITECTURE.md 10.8).
	if a.Preferences != nil && a.startupSound() {
		speech.PlaySignature()
	}
	if waiting != "" {
		go a.show(waiting)
	} else if v := a.vault(); v.Exists && v.KeyRequired && !v.Key && v.KeyOffered {
		// The security key the policy imposes, asked once the space is open
		// (ARCHITECTURE.md 6.0.1): the full view shows the question.
		go a.show(ViewFull)
	}
}

// Shutdown stops sending events to the interface.
func (a *App) Shutdown(ctx context.Context) {
	a.mu.Lock()
	for _, p := range a.filePresentations {
		if p.timer != nil {
			p.timer.Stop()
		}
	}
	clear(a.filePresentations)
	if a.creationCancel != nil {
		a.creationCancel()
	}
	a.mu.Unlock()
	if a.Sound != nil && a.Sound.Capture != nil {
		a.Sound.Capture.Close()
	}
	a.closeVoice()
	a.mu.Lock()
	a.ready = false
	a.mu.Unlock()
}

// BeforeClose hides the window instead of quitting: the backend keeps
// serving the bars, and the next bar click opens a view again.
func (a *App) BeforeClose(ctx context.Context) bool {
	a.Audio.StopMeter()
	a.mu.Lock()
	quitting := a.quitting
	a.mu.Unlock()
	if quitting {
		return false
	}
	// The close hook runs on GTK: the fade and blank-page handshake must
	// run elsewhere so GTK can continue drawing and processing events.
	go a.hide()
	return true
}

// Quit stops the application for real, for example on SIGTERM, unlike a
// window close which only hides the window.
func (a *App) Quit() {
	a.mu.Lock()
	a.quitting = true
	ctx := a.ctx
	a.mu.Unlock()
	// The VMs go on; their screens close with the interface. The page of a
	// captive portal closes, its VM with it.
	a.Environments.Close()
	if a.Portal != nil {
		a.Portal.Close()
	}
	if ctx == nil {
		return
	}
	if a.exit != nil {
		a.exit()
		return
	}
	a.window().Quit()
}

// Background returns the window colour behind the page, dark as Osixia
// Atoll, so that a window never flashes white while it is mapped.
func Background() (r, g, b uint8) { return 10, 10, 10 }

func (a *App) emit(name string, data any) {
	a.mu.Lock()
	ready := a.ready
	a.mu.Unlock()
	if ready {
		a.window().Emit(name, data)
	}
}

// openTarget handles a click of the bar of output: the Osixia Atoll logo opens the
// full view on the home page; the indicators and the name of the environment
// open their compact view, or the matching page when the full view is shown.
// A second click on the icon of the view shown closes it.
func (a *App) openTarget(target, output, source string) {
	// Each send of files has its icon and its own view: the click names it.
	var offers []filesend.Offer
	if target == "files" && a.Files != nil {
		offers = a.Files.Offers()
	}
	a.mu.Lock()
	// Diagnosis of the clicks that seem lost: remove once understood.
	log.Printf("bar: click %s on %s (visible %t, view %s, device %s, dismissed %s %v ago)", target, output, a.visible, a.view, a.device, a.dismissed, time.Since(a.dismissedAt).Round(time.Millisecond))
	screen := a.viewOutput()
	if output != "" {
		a.output = output
	}
	// The power key, or its icon of the bar: the full view, if shown, asks
	// what the computer does; otherwise that question alone, over the
	// veils.
	if target == "power" {
		asked := a.visible && a.view != ViewMini
		a.mu.Unlock()
		if !asked {
			a.show(ViewDialog)
		}
		a.emit("shutdown:ask", nil)
		return
	}
	// The keys Windows and Escape, for whoever does without a mouse, all
	// keys of an islet going to it: they open « Afficher », what one does
	// most, going from islet to islet, ready for the keyboard (labwc
	// focuses the window it maps), and close Osixia Atoll, whatever its
	// view, as Escape does from inside. Alt and 1, 2 or 3 then go to the
	// other views (API.OpenView).
	if target == "atoll" {
		if a.visible {
			a.mu.Unlock()
			a.hide()
			return
		}
		a.device, a.panel, a.keys = DeviceEnvironment, "home", true
		a.mu.Unlock()
		a.show(ViewMini)
		return
	}
	if target == "home" {
		if a.visible && a.view == ViewFull && a.panel == "home" {
			a.mu.Unlock()
			a.hide()
			return
		}
		a.panel = "home"
		a.mu.Unlock()
		a.show(ViewFull)
		return
	}
	d, ok := devices[target]
	if !ok {
		a.mu.Unlock()
		return
	}
	// The click on the icon of a compact view closed by its loss of focus
	// closes it, as the icon does.
	if d.device == DeviceFiles {
		var ok bool
		if source, ok = filesSourceFor(offers, source, a.filesSource); !ok {
			log.Printf("bar: click on a send of %q that is gone", source)
			a.mu.Unlock()
			return
		}
	}
	var revision uint64
	for _, o := range offers {
		if o.Source == source {
			revision = o.Revision
			break
		}
	}
	same := d.device != DeviceFiles || a.filesSource == source && a.filesRevision == revision
	if !a.visible && a.dismissed == d.device && (d.device != DeviceFiles || a.dismissedFiles == source) && time.Since(a.dismissedAt) < dismissDelay {
		log.Printf("bar: click %s ignored after loss of focus (%v)", target, time.Since(a.dismissedAt).Round(time.Millisecond))
		a.dismissed = ""
		a.mu.Unlock()
		return
	}
	if a.visible && a.view == ViewMini && a.device == d.device && same {
		a.mu.Unlock()
		a.hide()
		return
	}
	view := ViewMini
	if a.visible && a.view == ViewFull {
		view = ViewFull
	}
	stays := view == ViewMini && a.staysFor(d.device, screen)
	a.device, a.panel = d.device, d.panel
	if d.device == DeviceFiles {
		a.filesSource, a.filesRevision = source, revision
	}
	if d.device == DeviceClipboard && a.clipboardTransfer == nil {
		a.clipboardFailed = false
	}
	a.mu.Unlock()
	if stays {
		a.switchMini()
		return
	}
	a.show(view)
}

// settleDelay lets the settings read the devices already plugged in at
// startup, as does their first reading: they wait quietly, marked on the
// bars, without asking.
const settleDelay = 5 * time.Second

// askDevice asks where to use a device that just appeared, plugged in or
// switched on, and waits for the user's choice: its compact USB,
// Bluetooth or camera view opens under the bar of the environment shown where it may
// go, as a click on its icon would, so that the question comes where one
// looks rather than on the home page (ARCHITECTURE.md 10.4). The full
// interface open, the lock screen included, is left as it is.
func (a *App) askDevice() {
	list := a.Settings.Snapshot().Devices
	a.mu.Lock()
	present, fresh := appeared(a.present, list)
	a.present = present
	settled := time.Now().After(a.asksFrom)
	a.mu.Unlock()
	if fresh == nil || !settled {
		return
	}
	output := a.askOn(*fresh)
	targetName := peripheralTarget(*fresh)
	target, ok := devices[targetName]
	if output == "" || !ok {
		return
	}
	a.mu.Lock()
	if a.visible && (a.view == ViewFull || a.device == target.device && a.output == output) {
		a.mu.Unlock()
		return
	}
	a.output, a.device, a.panel = output, target.device, target.panel
	a.asking, a.askedOn = "", ""
	if fresh.AsksKeyboard() {
		a.asking, a.askedOn = fresh.ID, output
	}
	a.mu.Unlock()
	a.show(ViewMini)
}

// followAsk moves the question of a keyboard to the screen it belongs on
// (askOn) when that screen changes while it waits: asked while the screens
// of a dock come back, it opened on another screen and stayed there
// (19 novembre 2026). The question moved by the person, answered or closed
// stays as it is.
func (a *App) followAsk() {
	a.mu.Lock()
	id, on, device := a.asking, a.askedOn, a.device
	asked := id != "" && a.visible && a.view == ViewMini && a.output == on
	a.mu.Unlock()
	if !asked {
		return
	}
	var keyboard *settings.Device
	for _, d := range a.Settings.Snapshot().Devices {
		if d.ID == id && d.Connected && d.AsksKeyboard() {
			keyboard = &d
			break
		}
	}
	if keyboard == nil || devices[peripheralTarget(*keyboard)].device != device {
		return
	}
	output := a.askOn(*keyboard)
	if output == "" || output == on {
		return
	}
	a.mu.Lock()
	if a.asking != id || !a.visible || a.view != ViewMini || a.output != on {
		a.mu.Unlock()
		return
	}
	a.output, a.askedOn = output, output
	a.mu.Unlock()
	log.Printf("view: question of a keyboard moved to %s", output)
	a.show(ViewMini)
}

// appeared returns the devices connected in list, and the first of them
// waiting for the user's choice that was not connected before; before is
// nil at the first reading, which only notes them.
func appeared(before map[string]bool, list []settings.Device) (map[string]bool, *settings.Device) {
	present := map[string]bool{}
	var fresh *settings.Device
	for i, d := range list {
		if !d.Connected {
			continue
		}
		present[d.ID] = true
		if fresh == nil && before != nil && !before[d.ID] && d.Pending() {
			fresh = &list[i]
		}
	}
	return present, fresh
}

// askOn is the primary screen of the environment shown where a waiting
// device may go, whose bar marks it, that where it served last first; empty
// without. A keyboard that waits to be accepted serves the host: it is asked
// about where one works, on the primary screen of the islet shown on the
// screen of the views, else of the first islet shown, else on the screen of
// the views.
func (a *App) askOn(d settings.Device) string {
	if d.AsksKeyboard() {
		a.mu.Lock()
		views := a.viewOutput()
		screens := slices.Clone(a.screens)
		a.mu.Unlock()
		plugged := func(o string) bool {
			return slices.ContainsFunc(screens, func(s bar.Screen) bool { return s.Name == o })
		}
		first := ""
		for _, s := range a.Environments.Statuses() {
			outputs := a.Environments.Screens(s.ID)
			if !s.Shown || len(outputs) == 0 || !plugged(outputs[0]) {
				continue
			}
			if slices.Contains(outputs, views) {
				return outputs[0]
			}
			if first == "" {
				first = outputs[0]
			}
		}
		if first != "" {
			return first
		}
		return views
	}
	first := ""
	snapshot := a.Settings.Snapshot()
	for _, s := range a.Environments.Statuses() {
		outputs := a.Environments.Screens(s.ID)
		if !s.Shown || len(outputs) == 0 || !slices.Contains(d.Allowed, s.ID) || (d.Kind != settings.KindCamera && a.Settings.PeripheralLevel(snapshot, s.ID, d.Bus) != settings.PeripheralPending) {
			continue
		}
		if s.ID == d.Last {
			return outputs[0]
		}
		if first == "" {
			first = outputs[0]
		}
	}
	return first
}

func peripheralTarget(d settings.Device) string {
	if d.Kind == settings.KindCamera {
		return "camera"
	}
	return d.Bus
}

// dismissDelay bounds the focus changes that belong to a click: the click
// on the icon of a compact view that took the focus from it, and the window
// that showed again in another view.
const dismissDelay = 500 * time.Millisecond

// dismiss closes a compact view that lost the focus to a click elsewhere,
// in an environment or another window. The window losing the focus while it
// changes view does not count.
func (a *App) dismiss() {
	keep := a.keepTransferPanel()
	a.mu.Lock()
	if !a.visible || a.view != ViewMini || keep || a.filesTransition > 0 || time.Since(a.shownAt) < dismissDelay {
		a.mu.Unlock()
		return
	}
	log.Printf("bar: %s closed by a loss of focus", a.device)
	a.dismissed, a.dismissedAt, a.dismissedFiles = a.device, time.Now(), a.filesSource
	a.mu.Unlock()
	a.hide()
}

// hide hides the window, as closing it does.
func (a *App) hide() {
	// The locked screen stays until the code of unlocking.
	a.mu.Lock()
	locked := a.lockPhase == station.PhaseLocked || a.lockPhase == station.PhaseOff
	a.mu.Unlock()
	if locked {
		return
	}
	a.Audio.StopMeter()
	// Who hides it, on the journal: a window that hides by itself is
	// otherwise hard to explain.
	if pc, _, _, ok := runtime.Caller(1); ok {
		if f := runtime.FuncForPC(pc); f != nil {
			log.Printf("view: hidden by %s", strings.TrimPrefix(f.Name(), "github.com/osixia/atoll/ui/internal/desktop."))
		}
	}
	a.mu.Lock()
	a.asking, a.askedOn = "", ""
	// Hiding the chooser abandons files still awaiting a destination: a
	// forgotten offer would stay open in the islet, which refuses its
	// updates meanwhile. Once a destination is chosen, hiding changes
	// nothing: the send keeps its icon in the bar, which shows it again,
	// and only its buttons stop (CancelFiles) or forget it (DismissFiles).
	unchosen, revision := "", a.filesRevision
	if a.visible && a.view == ViewMini && a.device == DeviceFiles {
		unchosen = a.filesSource
	}
	// The full window fades out (blank), then its veils, once it is hidden:
	// fading together, the window and the veil behind it looked stuck to each
	// other.
	fade := a.visible && a.view == ViewFull
	a.waiting = ""
	a.visible = false
	a.mu.Unlock()
	// Hide the page before removing an offer or a result: otherwise its
	// empty state can flash and shrink the window.
	a.blank(fade)
	a.window().Hide()
	if unchosen != "" && a.Files != nil {
		a.Files.DeclineUnchosen(unchosen, revision)
	}
	a.applyPending()
	a.publishAll()
}

// applyPending shows the environments on the screens chosen while the full
// interface was open.
func (a *App) applyPending() {
	a.mu.Lock()
	l, aside, ctx := a.pending, a.pendingAside, a.ctx
	a.pending, a.pendingAside = nil, nil
	a.mu.Unlock()
	if l == nil {
		return
	}
	if err := a.Environments.SetLayoutAside(ctx, l, aside); err != nil {
		log.Printf("environments: %v", err)
	}
	a.restoreUnplugged()
}

// blank asks the page to show nothing and waits for it, briefly: the window
// shows its last frame again when it is mapped, which would flash the
// previous view before the next one. The page shows again once the next
// view is drawn. Closed, the full window fades out first (fade), its
// veils after it (hide): only the page can, labwc animates no
// window; the fades of the window itself by GTK made the openings slow and
// flicker (7 novembre 2026).
// It must not be called from the GTK main loop.
func (a *App) blank(fade bool) {
	done := make(chan struct{})
	a.mu.Lock()
	a.blanked = done
	ready := a.ready
	a.mu.Unlock()
	if !ready {
		return
	}
	wait := 150 * time.Millisecond
	if fade {
		wait += VeilBlank
	}
	a.emit("view:blank", map[string]bool{"fade": fade})
	select {
	case <-done:
	case <-time.After(wait):
	}
}

// pageBlanked is the answer of the page to blank.
func (a *App) pageBlanked() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blanked != nil {
		close(a.blanked)
		a.blanked = nil
	}
}

// veilDelay lets the bar processes show their veils before the full
// interface maps: mapped last, it keeps the keyboard focus. Match the
// opening transition of the veil (veil.tsx).
const veilDelay = 100 * time.Millisecond

// staysFor tells whether the window, showing a compact view opened on the
// given screen, stays to show the next one (switchMini): from a compact view
// on the right to another on the same screen, where labwc would put it back.
// The islet chooser is on the left; leaving a send of files without a
// destination abandons it, which hide does. The caller holds a.mu.
func (a *App) staysFor(next Device, screen string) bool {
	return a.visible && a.view == ViewMini && a.viewOutput() == screen &&
		a.device != DeviceFiles && a.device != DeviceEnvironment && next != DeviceEnvironment
}

// switchMini goes from a compact view to another on the right of the same
// screen without hiding the window, which would make it flash: same width,
// same place, only its title and its height change. The page swaps its
// content in a short animation and asks for the new height (fitMini) when
// its frame reaches it, before growing or after shrinking.
func (a *App) switchMini() {
	started := time.Now()
	a.Audio.StopMeter()
	a.mu.Lock()
	device, panel, keys := a.device, a.panel, a.keys
	a.keys = false
	// The window has the height of the previous view: the first height asked
	// resizes it, even the one this view had last time.
	delete(a.fitted, device)
	title, _ := miniWindow(device)
	if screen := a.viewScreen(); a.labwcConfig != "" && screen.Name != "" {
		title = bar.CompactTitle(title, screen.Name)
	}
	a.shownAt = time.Now()
	a.mu.Unlock()
	a.window().SetTitle(title)
	a.emit("view:changed", viewChange(ViewMini, panel, device, keys, true))
	a.publishAll()
	log.Printf("view: mini switched to %s in %v", device, time.Since(started).Round(time.Millisecond))
}

// show displays the window in the given view. On Wayland, an application
// cannot position its window: the compositor places it when it is mapped,
// with rules matching the window title (see deploy/labwc). The window is
// therefore hidden before a view change and shown again afterwards.
func (a *App) show(view View) {
	started := time.Now()
	defer func() {
		log.Printf("view: %s window shown in %v", view, time.Since(started).Round(time.Millisecond))
	}()
	a.mu.Lock()
	// Locked, only the locked screen, in the full window.
	if a.lockPhase != "" {
		view = ViewFull
	}
	// Shown before its page has loaded, the window stayed blank, at the
	// size of the compact view, with the veils over the other screens
	// (clicks on the bar a few seconds after the start, 28 octobre 2026).
	if !a.ready {
		a.waiting = view
		a.mu.Unlock()
		return
	}
	visible := a.visible
	a.visible, a.shownAt = true, time.Now()
	a.mu.Unlock()
	if visible {
		a.Audio.StopMeter()
		a.blank(false)
		a.window().Hide()
	}
	var measured chan struct{}
	if view == ViewMini {
		a.applyPending()
		measured = make(chan struct{})
		a.mu.Lock()
		a.measured = measured
		a.mu.Unlock()
	}
	a.applyView(view)
	// A compact view shows at the height of its content: shown at that of
	// its last opening, then fitted, it moved under the eyes.
	if measured != nil {
		select {
		case <-measured:
		case <-time.After(200 * time.Millisecond):
		}
	}
	// The veils follow the full view and the question asked alone: they
	// cover every screen, that of the window below it.
	a.publishAll()
	if view != ViewMini {
		time.Sleep(veilDelay)
	}
	a.window().Unminimise()
	a.window().Show()
}

// viewChange tells the page its new view; switched: from a compact view to
// another, the window shown all along; keys: asked from the keyboard.
func viewChange(view View, panel string, device Device, keys, switched bool) map[string]string {
	change := map[string]string{"view": string(view), "panel": panel, "device": string(device)}
	if switched {
		change["switch"] = "true"
	}
	if keys {
		change["keys"] = "true"
	}
	return change
}

func (a *App) applyView(view View) {
	a.mu.Lock()
	a.view = view
	panel, device, keys := a.panel, a.device, a.keys
	a.keys = false
	fitted := a.fitted[device]
	// The full interface goes to the screen of the bar clicked and takes
	// it whole under its bar; without bars, labwc places it.
	full, width, height := FullTitle, FullWidth, FullHeight
	dialog := FullTitle
	// The page takes the size of the screen it opens on (internal/zoom),
	// and the window its pixels.
	screen := a.viewScreen()
	if a.labwcConfig != "" && len(a.screens) > 0 {
		output := a.viewOutput()
		full, dialog = bar.FullTitle(output), bar.DialogTitle(output)
		if screen.Name != "" {
			width, height = bar.FullSize(screen)
		}
	}
	a.mu.Unlock()
	a.window().SetZoom(screen.Zoom())
	// On Linux, Wails queues size limits on the GTK main loop but resizes
	// immediately. WindowGetSize waits for the queue, so the resize is not
	// clamped by the limits of the previous view. It must therefore never be
	// called from the GTK main loop itself (Startup, BeforeClose).
	if view == ViewMini {
		title, height := miniWindow(device)
		if a.labwcConfig != "" && screen.Name != "" {
			title = bar.CompactTitle(title, screen.Name)
		}
		if fitted > 0 {
			height = fitted
		}
		a.window().SetTitle(title)
		sizeWindow(a.window(), screen.Whole(screen.Px(MiniWidth), true), screen.Whole(screen.Px(height), true))
	} else if view == ViewDialog {
		a.window().SetTitle(dialog)
		width, height := bar.DialogSize(screen)
		sizeWindow(a.window(), width, height)
	} else {
		a.window().SetTitle(full)
		sizeWindow(a.window(), width, height)
	}
	a.emit("view:changed", viewChange(view, panel, device, keys, false))
}

// miniWindow gives the title of a compact view and its maximum height,
// MiniMaxHeight for all of them.
func miniWindow(device Device) (title string, height int) {
	switch device {
	case DeviceWiFi:
		return MiniWiFiTitle, MiniMaxHeight
	case DeviceCable:
		return MiniCableTitle, MiniMaxHeight
	case DeviceUSB:
		return MiniDevicesTitle, MiniMaxHeight
	case DeviceBluetooth:
		return MiniBluetoothTitle, MiniMaxHeight
	case DeviceCamera:
		return MiniCameraTitle, MiniMaxHeight
	case DeviceEnergy:
		return MiniEnergyTitle, MiniMaxHeight
	case DeviceDisplay:
		return MiniDisplayTitle, MiniMaxHeight
	case DeviceEnvironment:
		return MiniEnvironmentTitle, MiniMaxHeight
	case DeviceConnection:
		return MiniConnectionTitle, MiniMaxHeight
	case DeviceFiles:
		return MiniFilesTitle, MiniMaxHeight
	case DeviceClipboard:
		return "Osixia Atoll · Copier-coller", MiniMaxHeight
	case DeviceControl:
		return MiniControlTitle, MiniMaxHeight
	case DeviceAttention:
		return "Osixia Atoll · En attente", MiniMaxHeight
	case DeviceProtection:
		return "Osixia Atoll · Protection réduite", MiniMaxHeight
	case DeviceAdmin:
		return "Osixia Atoll · Mode administrateur", MiniMaxHeight
	case DeviceUpdates:
		return "Osixia Atoll · Mises à jour", MiniMaxHeight
	case DeviceDisk:
		return "Osixia Atoll · Protection du disque", MiniMaxHeight
	case DeviceShutdown:
		return MiniShutdownTitle, MiniMaxHeight
	case DeviceAbout:
		return "Osixia Atoll · À propos", MiniMaxHeight
	}
	return MiniTitle, MiniMaxHeight
}

// viewScreen is the screen of the views, zero without bars: its size then
// gives 1. The caller holds a.mu.
func (a *App) viewScreen() bar.Screen {
	output := a.viewOutput()
	if i := slices.IndexFunc(a.screens, func(s bar.Screen) bool { return s.Name == output }); i >= 0 {
		return a.screens[i]
	}
	return bar.Screen{}
}

// screenRoom is the height, in pixels of the page, left on a screen for a
// compact view, from its top under the bar to a margin above the bottom of
// the screen: on a small screen, the view scrolls rather than goes past it.
// Without screen (no bars), no limit.
func screenRoom(s bar.Screen) int {
	if s.Height <= 0 {
		return math.MaxInt
	}
	room := s.Height - bar.BarHeight(s) - s.Px(bar.CompactGap) - s.Px(MiniScreenMargin)
	return max(int(float64(room)/s.Zoom()), MiniMinHeight)
}

// fitMini fits a compact view to the height of its content, within its
// limits, and within its screen (screenRoom): the window follows at once while it shows that view, else when it
// shows it again. labwc keeps its top edge, under the bar. Heights count
// pixels of the page, which the window takes at the size of its screen.
func (a *App) fitMini(device Device, height int) int {
	_, maximum := miniWindow(device)
	a.mu.Lock()
	height = min(max(height, MiniMinHeight), min(maximum, screenRoom(a.viewScreen())))
	if a.measured != nil && a.device == device {
		defer close(a.measured)
		a.measured = nil
	}
	if a.fitted[device] == height {
		a.mu.Unlock()
		return height
	}
	if a.fitted == nil {
		a.fitted = map[Device]int{}
	}
	a.fitted[device] = height
	shown := a.visible && a.view == ViewMini && a.device == device
	screen := a.viewScreen()
	a.mu.Unlock()
	if shown {
		sizeWindow(a.window(), screen.Whole(screen.Px(MiniWidth), true), screen.Whole(screen.Px(height), true))
	}
	return height
}

// instance follows the guest agents connected to the gateway, to which the
// session lock will go.
func (a *App) instance(id string, connected bool) {
	// A new service may be another version: osixia-atoll-agent tells it again.
	a.guestUpdate.mu.Lock()
	delete(a.guestUpdate.versions, id)
	// A refused update must not occupy the file channel again on each
	// reconnect. A different fingerprint or an explicit retry can proceed.
	if connected && !a.guestUpdate.status[id].Retry {
		delete(a.guestUpdate.attempted, id)
		delete(a.guestUpdate.last, id)
	}
	a.guestUpdate.mu.Unlock()
	a.mu.Lock()
	if connected {
		a.instances[id] = true
		if ch := a.guestAgentWaits[id]; ch != nil {
			close(ch)
			delete(a.guestAgentWaits, id)
		}
	} else {
		delete(a.instances, id)
	}
	a.mu.Unlock()
	a.wakeClipboard()
	if !connected && a.Files != nil {
		a.Files.Disconnected(id)
	}
	a.emit("network:changed", nil)
}

// showPanel follows the page the full interface shows: the waves of the
// veils take its colour.
func (a *App) showPanel(panel string) {
	a.mu.Lock()
	changed := a.panel != panel
	a.panel = panel
	a.mu.Unlock()
	if changed {
		a.publishAll()
	}
}

// publishAll sends the current state to the bars.
func (a *App) publishAll() {
	if a.Gateway != nil {
		a.Gateway.SetSharing(len(environments.List()) > 1)
	}
	a.Bars.Publish(a.barState())
}

// barState is what the bars show: the host states, the environment of each
// screen, and on the primary screen of each environment shown its states,
// without those of other environments (ARCHITECTURE.md 10.7).
func (a *App) barState() bar.State {
	org := policy.Organization{}
	if o := a.organization(); o != nil {
		org = *o
	}
	out, in := a.Audio.Feedback(), a.Audio.InputFeedback()
	a.mu.Lock()
	primary := bar.Primary(a.screens)
	openTarget, openOutput, openSource := "", "", ""
	if a.visible && a.view == ViewMini {
		openTarget, openOutput = string(a.device), a.viewOutput()
		if a.device == DeviceFiles {
			openSource = a.filesSource
		}
	}
	osixiaAtoll, page := "", bar.Environment{}
	asking := a.questionOpen && a.visible && a.view == ViewFull
	if a.visible && a.view != ViewMini {
		osixiaAtoll = a.viewOutput()
	}
	if a.visible && a.view == ViewFull {
		// All pages of an islet, including its resources, use its colour.
		if e, ok := environments.Find(panelIsletID(a.panel)); ok {
			page = bar.Environment{ID: e.ID, Name: e.Name, Color: e.Color, Icon: e.Icon}
		}
	}
	identify, idleWarning, locked := a.identify, a.idleWarning, a.lockPhase != ""
	leaving := a.leaving != nil
	screens := slices.Clone(a.screens)
	a.mu.Unlock()
	// Locked or turning off, the colours of the person open, as the screen
	// of the full interface (lock-screen.tsx, shutdown-screen.tsx), on our
	// ISO: in an added session, the people of the other accounts listed to
	// the administrator mode do not count.
	person := ""
	if locked || leaving {
		if persons := a.persons(); len(persons) > 1 && a.personsAddable() {
			for _, p := range persons {
				if p.Open {
					person = p.ID
				}
			}
		}
	}
	shown := map[string]bar.Environment{}
	for _, s := range screens {
		if e, ok := a.Environments.ShownOn(s.Name); ok {
			shown[s.Name] = bar.Environment{ID: e.ID, Name: e.Name, Color: e.Color, Icon: e.Icon}
		}
	}
	// An operation under way shows on the screens it opens on, or on those
	// of the environment it closes or puts aside.
	statuses := a.Environments.Statuses()
	for _, s := range statuses {
		if s.Operation == "" {
			continue
		}
		outputs := a.Environments.Screens(s.ID)
		if kind, screens, ok := a.Environments.Operation(s.ID); ok && kind == environments.OperationOpening {
			outputs = screens
		} else {
			outputs = slices.DeleteFunc(outputs, func(o string) bool { return shown[o].Name != s.Name })
		}
		for _, o := range outputs {
			shown[o] = bar.Environment{ID: s.ID, Name: s.Name, Color: s.Color, Icon: s.Icon, Operation: string(s.Operation)}
		}
	}
	snapshot := a.Settings.Snapshot()
	indicators := map[string]bar.Indicators{}
	for _, s := range statuses {
		if outputs := a.Environments.Screens(s.ID); s.Shown && len(outputs) > 0 {
			indicators[outputs[0]] = a.indicators(s.Environment, snapshot)
		}
	}
	if len(indicators) == 0 && primary != "" {
		indicators[primary] = a.indicators(environments.Environment{}, snapshot)
	}
	return bar.State{
		OpenTarget:        openTarget,
		OpenOutput:        openOutput,
		OpenSource:        openSource,
		Identify:          identify,
		Places:            bar.Places(screens),
		IdleWarning:       idleWarning,
		Locked:            locked,
		Leaving:           leaving,
		Person:            person,
		OsixiaAtoll:       osixiaAtoll,
		Page:              page,
		Asking:            asking,
		Shown:             shown,
		Indicators:        indicators,
		HighContrast:      a.highContrast(),
		Organization:      org.Name,
		OrganizationLogo:  &org.Logo,
		Audio:             bar.Audio{Available: out.Available, Volume: out.Volume, Muted: out.Muted},
		Microphone:        bar.Audio{Available: in.Available, Volume: in.Volume, Muted: in.Muted},
		Power:             a.power(),
		NightLight:        a.Display.Current().NightLight,
		BatteryPercentage: a.batteryPercentage(),
		Airplane:          a.Preferences.Airplane().On,
		Bluetooth:         bluetoothOn(snapshot),
		Returning:         a.inputsReturning(),
		AdminUntil:        adminUntil(a.admin()),
		AdminShown:        a.adminShownNow(),
		ReducedProtection: reducedProtection(snapshot.Devices, a.holdings()),
		UpdateNotice:      a.updateNotice(),
		Anomaly:           a.problem(snapshot).Grave(),
		Link:              link(snapshot),
		WavesStill:        a.Waves().Still || a.powerSaving(),
		WavesHidden:       a.Waves().Hidden,
		LightsHidden:      a.Waves().LightsHidden,
		BackgroundPicture: a.refreshBackground(),
		SpaceAside:        personal.DoorClosed(),
	}
}

// reducedProtection tells that something runs less protected than chosen,
// for the badge of the bars: a device lent to the computer (a docking
// station), devices plugged where the computer keeps its USB sockets while
// the USB VM holds the others. A protection the person chose basic, or the
// only one the computer allows, is none: the badge would never leave.
func reducedProtection(devices []settings.Device, holdings []agentclient.Holding) bool {
	for _, d := range devices {
		if d.Connected && (d.Lend == "lent" || d.Lend == "preparing") {
			return true
		}
	}
	for _, h := range holdings {
		if h.Function == "usb" && h.Holder == "vm" && len(h.UnprotectedKinds) > 0 {
			return true
		}
	}
	return false
}

// link is the access of the host to the network: the wired network first,
// else the Wi-Fi, marked when a captive portal asks for a sign-in.
func link(d settings.Snapshot) bar.Link {
	portal := d.Portal.Detected
	for _, e := range d.Ethernet {
		if e.Connected {
			return bar.Link{Kind: "ethernet", Name: e.Connection, Portal: portal}
		}
	}
	for _, n := range d.Networks {
		if n.Active {
			return bar.Link{Kind: "wifi", Bars: n.Bars, Name: n.Name, Portal: portal}
		}
	}
	return bar.Link{Kind: "none"}
}

// indicators are the states of an environment in the bars; one without
// network has no network icon. Without environment, they are those of the
// host.
func (a *App) indicators(e environments.Environment, s settings.Snapshot) bar.Indicators {
	network := settings.NetworkNone
	if e.ID == "" || a.environmentNetwork(e.ID) {
		if e.ID != "" {
			network = s.LinkLevel
		}
		if a.Agent != nil && network != settings.NetworkActionRequired {
			network = a.Agent.Level(e.ID, network)
		}
	}
	i := bar.Indicators{
		Network:   network,
		USB:       a.Settings.PeripheralLevel(s, e.ID, settings.BusUSB),
		Bluetooth: a.Settings.PeripheralLevel(s, e.ID, settings.BusBluetooth),
		Camera:    settings.CameraStatus(s.Devices, e.ID, s.DevicesError),
	}
	if e.ID != "" {
		if len(environments.List()) > 1 {
			i.Files = a.filesIndicator(e.ID)
		}
		if a.Agent != nil {
			// Only advertise clipboard sharing when the agent says it is on, and
			// for this islet: to send, or while it receives. An unavailable or
			// older agent leaves the icon hidden too.
			r := a.Agent.ClipboardSending()
			if len(environments.List()) > 1 && r.GetEnabled() {
				send, receive := !slices.Contains(r.GetNoSend(), e.ID), !slices.Contains(r.GetNoReceive(), e.ID)
				activity := a.clipboardActivity(e.ID)
				if send || receive && activity != "" {
					i.Clipboard, i.ClipboardActivity = true, activity
				}
			}
		}
	}
	// The first device that waits for a choice here, by its bus and kind,
	// known to the computer, for the label of the bar.
	for _, d := range s.Devices {
		pending := d.Bus == settings.BusUSB && i.USB == settings.PeripheralPending || d.Bus == settings.BusBluetooth && i.Bluetooth == settings.PeripheralPending
		if d.Kind != settings.KindCamera && pending && d.Pending() && (d.AsksKeyboard() || d.Lend == "waiting" || slices.Contains(d.Allowed, e.ID)) {
			i.Waiting = settings.KindKey(d.Bus, d.Kind)
			break
		}
	}
	// Its private networks, or those of the computer on a screen without
	// environment.
	if e.ID == "" {
		i.Private = a.privateShield(agentclient.HostEnvironment)
	} else if network != settings.NetworkNone {
		i.Private = a.privateShield(e.ID)
	}
	// What is turned off in the page of the environment leaves its bar, as
	// USB, Bluetooth and the network do.
	if e.ID != "" {
		if a.cameraClosed(e.ID) {
			i.Camera = settings.CameraNone
		}
		sound := a.environmentAudio(e.ID)
		i.NoSpeakers, i.NoMicrophone = !sound.Output, !sound.Input
		i.NoNetwork = network == settings.NetworkNone
		i.NoBluetooth = !a.buses(e.ID, settings.BusBluetooth)
	}
	i.CameraUsedBy, i.MicrophoneUsedBy, i.SpeakersUsedBy = a.mediaUsers(s)
	return i
}

// mediaUsers are the names of the islets that receive images of a camera,
// take the microphone or play sound now, any of them, shown or not: every bar
// marks them (ARCHITECTURE.md 10.7). The camera as the agent counts its bytes,
// the sound as the relays of the interface see it.
func (a *App) mediaUsers(s settings.Snapshot) (camera, microphone, speakers []string) {
	for _, e := range environments.List() {
		if slices.ContainsFunc(s.Devices, func(d settings.Device) bool {
			return d.Kind == settings.KindCamera && d.Attached == e.ID && d.Streaming
		}) {
			camera = append(camera, e.Name)
		}
		if a.Sound == nil {
			continue
		}
		out, in := a.Sound.Used(e.ID)
		if in {
			microphone = append(microphone, e.Name)
		}
		if out {
			speakers = append(speakers, e.Name)
		}
	}
	return camera, microphone, speakers
}

// microphoneUsers are names of islets, under a lock of their own: Sound asks
// the App what an islet may use while it holds its own.
type microphoneUsers struct {
	sync.Mutex
	names []string
}

// microphoneUsedBy are the names of the islets that take the microphone now.
func (a *App) microphoneUsedBy() []string {
	_, microphone, _ := a.mediaUsers(settings.Snapshot{})
	return microphone
}

// microphoneChanged has the interface read its state again when the islets
// that take the microphone changed, never for the speakers alone.
func (a *App) microphoneChanged() {
	a.micUsers.Lock()
	defer a.micUsers.Unlock()
	if names := a.microphoneUsedBy(); !slices.Equal(names, a.micUsers.names) {
		a.micUsers.names = names
		a.emit("environments:changed", nil)
	}
}

// viewOutput is the screen of the views of the interface: that of the bar
// last clicked, where they open, unless unplugged since, else the primary
// screen of the host. The caller holds a.mu.
func (a *App) viewOutput() string {
	if slices.ContainsFunc(a.screens, func(s bar.Screen) bool { return s.Name == a.output }) {
		return a.output
	}
	return bar.Primary(a.screens)
}

func (a *App) snapshot() State {
	u := a.Audio.Current()
	d := a.Settings.Snapshot()
	var vpn agentclient.State
	if a.Agent != nil {
		// Their uses name the islets by identifier, the computer by
		// HostEnvironment: the interface shows their names.
		vpn, d.Tunnels = a.Agent.Snapshot()
	}
	a.mu.Lock()
	view, panel, device, visible, filesSource, filesRevision := a.view, a.panel, a.device, a.visible, a.filesSource, a.filesRevision
	voiceEnhancement := a.voiceEnhancement
	output := a.viewOutput()
	screens := marks(a.screens)
	hostScreens := slices.Clone(a.screens)
	a.mu.Unlock()
	// The view shows the states of the environment of its screen, by
	// identifier. Without bars, the environment shown counts.
	environment := ""
	var barEnvironment environments.Environment
	if e, ok := a.Environments.ShownOn(output); ok {
		environment = e.ID
		barEnvironment = e
	} else if e, ok := a.Environments.Shown(); ok && output == "" {
		environment = e.ID
		barEnvironment = e
	}
	// The choice shows at once, also while the environments wait for the
	// full interface to close.
	chosen, _ := layout(hostScreens, a.chosenScreens(hostScreens), a.screenLimits())
	sound := map[string]preferences.Audio{}
	peripherals := map[string]preferences.Peripherals{}
	network := map[string]bool{}
	multiScreen, maxScreens := map[string]bool{}, map[string]int{}
	background := map[string]bool{}
	virtualization, secureBoot := map[string]bool{}, map[string]bool{}
	groups := map[string]string{}
	releases, names := map[string]string{}, map[string]string{}
	groupPolicies, groupImposed := a.groupPolicies()
	knownGroups := a.knownGroups()
	for _, g := range knownGroups {
		releases[g] = a.groupRelease(g)
		names[g] = a.groupName(g)
	}
	// On the host, the page of a captive portal is open while its VM shows.
	portal := d.Portal
	if a.Portal != nil {
		portal.Open = a.Portal.IsOpen()
		portal.Refused = portal.Detected && !portal.Open && a.Portal.IsRefused()
		portal.Unavailable = portal.Refused || portal.Detected && !portal.Open && a.Portal.Unavailable()
	}
	rules := map[string]settings.Rules{}
	for _, e := range environments.List() {
		sound[e.ID] = a.environmentAudio(e.ID)
		peripherals[e.ID] = a.environmentPeripherals(e.ID)
		network[e.ID] = a.environmentNetwork(e.ID)
		multiScreen[e.ID] = a.multiScreen(e.ID)
		background[e.ID] = a.keepRunning(e.ID)
		virtualization[e.ID] = a.virtualization(e.ID)
		secureBoot[e.ID] = a.secureBoot(e.ID)
		maxScreens[e.ID] = e.Screens
		groups[e.ID] = a.environmentGroup(e.ID)
		rules[e.ID] = a.environmentRules(e.ID)
	}
	rememberedDocks, dockSetting := a.dockSettings()
	backupChoices, backupsImposed := map[string]policy.AutomaticBackups{}, map[string]policy.BackupsImposed{}
	for _, e := range environments.List() {
		if e.Backupable {
			b, imposed := a.automaticBackups(e.ID)
			backupChoices[e.ID], backupsImposed[e.ID] = b, imposed
		}
	}
	voiceError := ""
	var attentionIndicators bar.Indicators
	if view == ViewMini && (device == DeviceAttention || device == DeviceControl) {
		attentionIndicators = a.indicators(barEnvironment, d)
	}
	voiceAvailable := a.Sound != nil && a.Sound.Capture != nil
	if a.Sound != nil && a.Sound.Capture != nil {
		voiceEnhancement = a.Sound.Capture.Voice()
		voiceError = a.Sound.Capture.Error()
	}
	var answering, silent, storagePaused []string
	if a.Agent != nil {
		storagePaused = a.Agent.StorageRoom().Paused
		answering, silent = a.Agent.IsletAnswers()
	}
	networkless, deviceFailures := a.isletFailures(d)
	return State{GuestUpdates: a.guestUpdateSnapshot(), GuestServices: a.guestServices(), AnsweringIslets: answering, SilentIslets: silent, NetworklessIslets: networkless, IsletDeviceFailures: deviceFailures, StoragePaused: storagePaused, BatteryPercentage: a.batteryPercentage(), AskDevices: a.askDevices(), Airplane: a.Preferences.Airplane().On || a.policy().RadiosNow().AirplaneImposed(), Waves: a.Waves(), WavesSaving: a.powerSaving(), BackgroundPicture: a.refreshBackground(), HomeCards: a.homeCards(), AppearanceImposed: a.appearanceImposed(), PolicyImposed: a.policyImposed(), CertificateNotice: a.policy().CertificateNoticeNow(), OrgNetworks: a.orgNetworks(), NetworkCertificate: vpn.NetworkCertificate, VoiceEnhancement: voiceEnhancement, VoiceEnhancementAvailable: voiceAvailable, VoiceEnhancementError: voiceError,
		VPN:  vpn,
		View: view, Visible: visible, Device: device, FilesSource: filesSource, FilesRevision: filesRevision, FilesBack: a.filesBackList(), Panel: panel, BarIndicators: attentionIndicators,
		Audio: u.Audio, AudioError: u.Error, Microphone: u.Microphone, MicrophoneError: u.MicrophoneError,
		Speakers: u.Speakers, Microphones: u.Microphones, AudioDevicesError: u.DevicesError, USBPriority: a.Audio.USBPriority.Current(), DeviceAccess: a.deviceAccess(), FileSending: a.fileSending(), FileOffers: a.fileOffers(), ClipboardSending: a.clipboardSending(), ClipboardProgress: a.clipboardProgress(),
		Networks: d.Networks, SavedNetworks: d.SavedNetworks, NetworkError: d.NetworkError, WiFiRadio: d.WiFiRadio,
		Ethernet: d.Ethernet, EthernetError: d.EthernetError, Power: a.power(),
		Tunnels: d.Tunnels, Portal: portal, Internet: d.Internet, Devices: d.Devices, DevicesError: d.DevicesError, Bluetooth: d.Bluetooth, Pointer: a.Pointer.Current(), Keyboard: a.Keyboard.Current(), Display: a.Display.Current(), Lock: a.lockState(), Leaving: a.leavingNow(), Environment: environment, Output: output, Screens: screens, EnvironmentColors: environments.Colors(),
		Environments: a.namedEnvironments(), EnvironmentScreens: map[string][]string(chosen), EnvironmentAudio: sound, EnvironmentPeripherals: peripherals, EnvironmentNetwork: network, RequiredIslets: a.requiredIslets(), RequiredHere: a.requiredHere(), WithdrawnIslets: a.withdrawnIslets(), CopyRefused: a.copyRefused(), ResetRefused: a.resetRefused(), RemovalRefused: a.removalRefused(), IsletPolicies: a.isletPolicies(), IsletChangesRefused: a.policy().IsletChangesRefused(), IsletCopiesRefused: a.policy().IsletCopiesRefused(), IsletResetsRefused: a.policy().IsletResetsRefused(), IsletRemovalsRefused: a.policy().IsletRemovalsRefused(), EnvironmentMultiScreen: multiScreen, EnvironmentMaxScreens: maxScreens, EnvironmentGroups: groups, Groups: knownGroups, GroupReleases: releases, GroupNames: names, GroupPolicies: groupPolicies, GroupImposed: groupImposed, StationRules: a.stationRules(), DevicePolicy: shownRules(a.policy().DevicesNow()), Isolation: a.computer().IsolationNow(), BluetoothBeforeOpening: a.computer().BluetoothBeforeOpeningOn(), StartAccessibility: a.startAccessibilityNow(), OrganizationBackground: a.organizationBackground(), EnvironmentRules: rules, HardenedKinds: settings.HardenedKinds, EnvironmentBackground: background, EnvironmentVirtualization: virtualization, EnvironmentSecureBoot: secureBoot, IsletSecureBootRequired: a.isletSecureBootRequired(), IsletGraphics3D: a.isletGraphics3D(), Passthrough: a.passthrough(), RememberedDocks: rememberedDocks, DockSetting: dockSetting, RetainedInputs: a.retainedInputs(),
		CanLogout: a.canLogout(),
		Transfer:  a.transferSettings(), HighContrast: a.highContrast(), ScreenReader: a.screenReader(), StartupSound: a.startupSound(), VoiceSpeed: a.readerSpeed(), AccessibilityImposed: a.accessibilityImposed(), UpdateRules: a.updateRules(), ComputerLimits: a.computer().Limits(), AdminCodeRequired: a.computer().AdminCodeRequiredOn(), PersonLimits: a.policy().Limits(), BatteryGuard: a.batteryNow(), BatteryRules: a.batteryRules(), CodeRules: a.codeRules(), StartOff: a.startOff(), MemoryReserve: a.memoryReserve(), BlockedModules: a.blockedModules(), HardwareOff: a.hardwareOff(), SecureJournal: a.secureJournal(), JournalKeyWaiting: a.journalKeyWaiting(), TimeServers: a.timeServers(), OwnAddresses: a.computer().LocalAddressesAllowed(), JournalRetention: a.journalRetention(), ComputerErase: a.computerErase(), IsletUpdates: a.isletUpdatesShown(), MicrophoneUsedBy: a.microphoneUsedBy(), KeyCopy: a.keyCopy(), SystemUpdate: a.systemUpdateShown(), Organization: a.organization(), OrganizationSees: a.organizationSees(), OrganizationLink: a.organizationLink(), OrganizationAssistance: a.organizationAssistance(), OrganizationEditable: a.organizationEditable(), PolicyCatalogs: a.policyCatalogs(), Admin: a.admin(), Vault: a.vault(), Persons: a.persons(), PersonsAddable: a.personsAddable(), AdminShown: a.adminShownNow(), Holdings: a.holdings(), Firmware: a.firmware(), ReducedProtection: reducedProtection(d.Devices, a.holdings()), UnsupportedLinux: a.unsupportedLinux(), Problem: a.problem(d), Returning: a.inputsReturning(), PublicName: a.publicName(), EnvironmentBackups: backupChoices, BackupsImposed: backupsImposed, LastBackups: a.lastBackups(), HomeOrder: a.homeOrder(), HomeOrderImposed: a.homeOrderImposed(),
		Locked: a.mdmLocks(),
	}
}

// IdentifyFor is how long the screens show their number.
const IdentifyFor = 3 * time.Second

// identifyScreens shows on every screen its number, from left to right, and
// its name, for a few seconds: the veils show them, the window of the
// interface shows its own. It returns the mark of the screen of the window.
func (a *App) identifyScreens() (bar.Mark, error) {
	a.mu.Lock()
	screens := slices.Clone(a.screens)
	a.mu.Unlock()
	if len(screens) == 0 {
		return bar.Mark{}, errors.New("Écrans indisponibles.")
	}
	marks := marks(screens)
	a.mu.Lock()
	a.identify = marks
	output := a.viewOutput()
	a.mu.Unlock()
	a.publishAll()
	time.AfterFunc(IdentifyFor, func() {
		a.mu.Lock()
		a.identify = nil
		a.mu.Unlock()
		a.publishAll()
	})
	for _, m := range marks {
		if m.Output == output {
			return m, nil
		}
	}
	return marks[0], nil
}

// followScreens follows a change of the screens of labwc: a layout applied,
// kept back or restored, a screen plugged in or unplugged. The bars, the
// veils and the environments go to the new screens. An environment shown
// whose screens are all unplugged takes a free screen, or is put aside,
// never over another nor closed (placeLost); it comes back once its screens
// do (restoreUnplugged).
func (a *App) followScreens() {
	a.follow.Lock()
	defer a.follow.Unlock()
	a.mu.Lock()
	launcher, ctx := a.launcher, a.ctx
	a.mu.Unlock()
	if launcher == nil {
		return
	}
	screens, err := a.barScreens()
	if err != nil {
		log.Printf("bars: %v", err)
		return
	}
	a.mu.Lock()
	if slices.Equal(screens, a.screens) {
		a.mu.Unlock()
		return
	}
	// The screens still there whose place or size changed: the environments
	// shown there take their new place (Manager.Reshow).
	var changed, added []string
	for _, s := range screens {
		if i := slices.IndexFunc(a.screens, func(p bar.Screen) bool { return p.Name == s.Name }); i >= 0 && a.screens[i] != s {
			changed = append(changed, s.Name)
		} else if i < 0 {
			added = append(added, s.Name)
		}
	}
	a.screens = screens
	full := a.visible && a.view != ViewMini
	view := a.view
	a.mu.Unlock()
	// Where each screen is, on the journal: a bar seen on another screen
	// after a dock came back could not be followed (19 novembre 2026).
	var places []string
	for _, s := range screens {
		places = append(places, fmt.Sprintf("%s %d,%d %dx%d", s.Name, s.X, s.Y, s.Width, s.Height))
	}
	log.Printf("screens: %s (plugged in %v, changed %v)", strings.Join(places, ", "), added, changed)
	l, lost := layout(screens, a.chosenScreens(screens), a.screenLimits())
	aside := placeLost(l, bar.Order(screens), lost, a.shownIDs())
	if err := launcher.Set(screens, l); err != nil {
		log.Printf("bars: %v", err)
	}
	// As for a choice of screens, the environments move once the full
	// interface closes.
	if full {
		a.mu.Lock()
		a.pending, a.pendingAside = l, aside
		a.mu.Unlock()
		// A larger size leaves fewer pixels of the page. Keep the open interface
		// inside that space, including its confirmation controls.
		a.applyView(view)
		// Under Wayland a window cannot move itself: it stayed where its
		// screen was, on another one, at the size and zoom of its own
		// (17 novembre 2026). Shown again, labwc places it anew on its
		// screen with the rule of its title; the page stays as it is, the
		// question of keeping the layout included.
		a.window().Hide()
		a.window().Show()
	} else {
		if err := a.Environments.SetLayoutAside(ctx, l, aside); err != nil {
			log.Printf("environments: %v", err)
		}
		a.restoreUnplugged()
	}
	if err := a.Environments.Reshow(ctx, changed); err != nil {
		log.Printf("environments: %v", err)
	}
	// A single islet shown takes the screens plugged in (screens_auto.go).
	go a.screensAdded(added)
	go a.followAsk()
	a.emit("environments:changed", nil)

	a.publishAll()
}

// buses tells whether an environment, by identifier, may receive the
// devices of a bus, as chosen in its page; an unknown one receives none.
func (a *App) buses(environment, bus string) bool {
	if _, ok := environments.Find(environment); !ok {
		return false
	}
	p := a.environmentPeripherals(environment)
	if bus == settings.BusUSB {
		return p.USB
	}
	return p.Bluetooth
}

// cameraClosed tells whether the rules close the camera to the islet id.
func (a *App) cameraClosed(id string) bool {
	if d := a.policy().IsletOf(a.isletKey(id)).DevicesNow(); d != nil && !d.Camera {
		return true
	}
	given, mine := a.devicePlaces(id)
	return devicekinds.ToIslet(given, mine, settings.KindCamera, settings.BusUSB, "", false) != ""
}

// hardening is what the user hardens of the device policy: the rules of the
// station, and for each environment its buses and its rules.
func (a *App) hardening() settings.Hardening {
	return settings.Hardening{
		Disabled: func(d settings.Device) string {
			if d.Bus != settings.BusUSB || settings.IsInput(d.Kind) || d.Kind == settings.KindAudio || d.Kind == settings.KindNetwork {
				return ""
			}
			access := a.deviceAccess()
			if !access.USBEnabled {
				return "accès USB désactivé"
			}
			if d.Kind == settings.KindCamera && !access.CameraEnabled {
				return "caméra désactivée"
			}
			return ""
		},
		Station: func(d settings.Device) string {
			given, mine := a.devicePlaces("")
			return devicekinds.Refusal(given, mine, d.Kind, d.Bus, d.Identity, false)
		},
		Bus: a.buses,
		// An unknown islet lets nothing in.
		Environment: func(environment string, d settings.Device) bool {
			if _, ok := environments.Find(environment); !ok {
				return false
			}
			if d.Kind == settings.KindCamera {
				if i := a.policy().IsletOf(a.isletKey(environment)).DevicesNow(); i != nil && !i.Camera {
					return false
				}
			}
			given, mine := a.devicePlaces(environment)
			return devicekinds.ToIslet(given, mine, d.Kind, d.Bus, d.Identity, false) == ""
		},
		Ask: a.askDevices,
	}
}

// setRules changes the rules of the station, or of an environment when id
// names one, kept by osixia-atoll-agent: the devices they now keep out come back to
// the host.
func (a *App) setRules(id string, rules settings.Rules) error {
	if err := rules.Validate(); err != nil {
		return err
	}
	if _, ok := environments.Find(id); id != "" && !ok {
		return errors.New("Îlot inconnu.")
	}
	err := a.changeDeviceRules(func(r *agentv1.DeviceRules) {
		if id == "" {
			r.Computer = ruleSetOf(rules)
		} else {
			islet(r, id).Rules = ruleSetOf(rules)
		}
	})
	if err != nil {
		return err
	}
	if hardenErr := a.Settings.Harden(a.hardening()); hardenErr != nil {
		err = hardenErr
	}
	a.NetworkChanged()
	return err
}

// setEnvironmentPeripherals chooses the buses an environment may receive
// devices from: the devices of a bus closed come back to the host, and its
// bar hides the bus.
func (a *App) setEnvironmentPeripherals(id string, p preferences.Peripherals) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	err := a.changeDeviceRules(func(r *agentv1.DeviceRules) {
		islet(r, id).UsbClosed, islet(r, id).BluetoothClosed = !p.USB, !p.Bluetooth
	})
	if err != nil {
		return err
	}
	if hardenErr := a.Settings.Harden(a.hardening()); hardenErr != nil {
		err = hardenErr
	}
	a.NetworkChanged()
	return err
}

// setEnvironmentGroup chooses the group of an environment. It applies at the
// next start of an environment: those in memory stay there until then.
func (a *App) setEnvironmentGroup(id string, group string) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	if a.policy().ArchipelagoOf(a.isletKey(id), group) != group {
		return errArchipelagoImposed
	}
	err := a.Preferences.SetEnvironmentGroup(id, group)
	a.emit("environments:changed", nil)
	go a.tellArchipelagos()
	return err
}

// setGroupName names a group, empty for its name by default.
func (a *App) setGroupName(group string, name string) error {
	if _, given := a.policy().Archipelagos[group]; given {
		return errImposed
	}
	err := a.Preferences.SetGroupName(group, name)
	a.emit("environments:changed", nil)
	return err
}

// setGroupRelease chooses what happens to the environments in memory of a
// group when one of another group starts.
func (a *App) setGroupRelease(group string, release string) error {
	if _, given := a.policy().Archipelagos[group]; given {
		return errImposed
	}
	if r := environments.Release(release); r != environments.ReleaseStandby && r != environments.ReleaseStop && r != environments.ReleaseNone {
		return errors.New("Comportement inconnu.")
	}
	err := a.Preferences.SetGroupRelease(group, release)
	a.emit("environments:changed", nil)
	go a.tellArchipelagos()
	return err
}

// environmentNetwork tells whether an environment has its network: chosen
// so here, and not cut by osixia-atoll-agent, by the person or by the policy.
func (a *App) environmentNetwork(id string) bool {
	return a.Preferences.EnvironmentNetwork(id) && (a.Agent == nil || !a.Agent.NetworkCut(id))
}

// keepCut tells osixia-atoll-agent the network of id is cut, when chosen so here
// and the agent does not know it yet: what was chosen before it decided
// joins it, in the safe direction only.
func (a *App) keepCut(ctx context.Context, id string) {
	if a.Agent == nil || a.Preferences.EnvironmentNetwork(id) || a.Agent.NetworkCut(id) {
		return
	}
	if err := a.Agent.SetIsletNetwork(ctx, id, false); err != nil {
		log.Printf("network: %s: cut not told to the agent: %v", id, err)
	}
}

// setEnvironmentNetwork chooses whether an environment has its network:
// osixia-atoll-agent closes it, or opens it unless the policy imposes it cut; its
// VM loses its network card at once, and its bar the network icon
// (ARCHITECTURE.md 9).
func (a *App) setEnvironmentNetwork(id string, on bool) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if a.Agent != nil {
		if err := a.Agent.SetIsletNetwork(ctx, id, on); err != nil {
			return err
		}
	}
	err := a.Environments.SetNetwork(ctx, id, on)
	if err == nil {
		err = a.Preferences.SetEnvironmentNetwork(id, on)
	}
	a.NetworkChanged()
	// Without network, its private networks have no use: their tunnels wait.
	go a.tellRunning()
	return err
}

// setEnvironmentMultiScreen chooses whether an environment may show on
// several screens, else on its primary screen only; its screens change at
// once.
func (a *App) setEnvironmentMultiScreen(id string, on bool) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	if on && !a.multiScreen(id) && a.Preferences.EnvironmentMultiScreen(id) {
		return errImposed
	}
	err := a.Preferences.SetEnvironmentMultiScreen(id, on)
	a.mu.Lock()
	bars := a.launcher != nil
	a.mu.Unlock()
	if !bars {
		a.publishAll()
	} else if lerr := a.setScreens(nil); lerr != nil {
		return lerr
	}
	return err
}

// setEnvironmentColor chooses the colour of an environment, in its bars and
// in the interface; empty gives back that of the catalog.
func (a *App) setEnvironmentColor(id, color string) error {
	if policy.Imposed(a.policy().IsletOf(a.isletKey(id)).Color, false) {
		return errImposed
	}
	if color != "" && !environments.ValidColor(color) {
		return errors.New("Couleur invalide.")
	}
	err := a.Preferences.SetEnvironmentColor(id, strings.ToLower(color))
	a.applyIsletAppearance()
	a.emit("environments:changed", nil)
	a.publishAll()
	return err
}

// setEnvironmentIcon updates every view and saves the choice.
func (a *App) setEnvironmentIcon(id, icon string) error {
	if policy.Imposed(a.policy().IsletOf(a.isletKey(id)).Icon, false) {
		return errImposed
	}
	if icon != "" && !environments.ValidIcon(icon) {
		return errors.New("Icône inconnue.")
	}
	err := a.Preferences.SetEnvironmentIcon(id, icon)
	a.applyIsletAppearance()
	a.emit("environments:changed", nil)
	a.publishAll()
	return err
}

// setEnvironmentAudio chooses the sound of the host an environment gets: the
// host cuts the rest, and its bar hides what it does not get.
func (a *App) setEnvironmentAudio(id string, sound preferences.Audio) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	// What the computer cuts shows off on every islet: the choice of the
	// islet is kept, not overwritten by the off it shows.
	access := a.deviceAccess()
	if !access.SpeakersEnabled || a.speakersForbidden(id) {
		sound.Output = a.Preferences.EnvironmentAudio(id).Output
	}
	engine, libvirt := a.Environments.Engine.(*environments.Libvirt)
	managed := a.managedAudio(id)
	if libvirt {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if managed && access.SpeakersEnabled && !a.speakersForbidden(id) && sound.Output != a.environmentAudio(id).Output {
			if a.Agent == nil {
				return errors.New("Le service Osixia Atoll ne répond pas.")
			}
			if err := a.Agent.SetIsletSpeakers(ctx, id, sound.Output); err != nil {
				return err
			}
			if a.Sound != nil {
				a.Sound.Apply()
			}
		}
		if err := engine.PrepareCapture(ctx, id); err != nil {
			return err
		}
	}
	if a.Sound != nil && a.Sound.Capture != nil && access.MicrophoneEnabled {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := a.Sound.Capture.SetAllowed(ctx, id, sound.Input); err != nil {
			return err
		}
	}
	var err error
	if !managed {
		err = a.Preferences.SetEnvironmentAudio(id, sound)
	}
	if a.Sound != nil {
		a.Sound.Apply()
	}
	a.publishAll()
	return err
}

func (a *App) managedAudio(id string) bool {
	if a.Environments == nil {
		return false
	}
	engine, ok := a.Environments.Engine.(*environments.Libvirt)
	return ok && engine.IsManaged(id)
}

func (a *App) environmentAudio(id string) preferences.Audio {
	sound := a.Preferences.EnvironmentAudio(id)
	if a.managedAudio(id) {
		rule := a.policy().IsletOf(a.isletKey(id)).Speakers
		sound.Output = a.Agent != nil && a.Agent.IsletSpeakers(id, rule == nil || bool(rule.Value))
	}
	if a.Sound != nil && a.Sound.Capture != nil {
		sound.Input = a.Agent != nil && a.Agent.CaptureAllowed(id)
	}
	// The speakers of the computer off, or forbidden to this islet, it does
	// not play; the microphone off, osixia-atoll-agent gives it to none
	// (CaptureAllowed).
	if !a.deviceAccess().SpeakersEnabled || a.speakersForbidden(id) {
		sound.Output = false
	}
	return sound
}

// setEnvironmentScreens chooses the host screens of an environment, its
// primary screen first, among those that carry a bar. The arrangement and
// the modes of the screens stay shared by every environment.
func (a *App) setEnvironmentScreens(id string, outputs []string) error {
	return a.setScreens(map[string][]string{id: outputs})
}

// setScreens chooses the host screens of several environments at once, then
// moves those shown together.
func (a *App) setScreens(changes map[string][]string) error {
	a.follow.Lock()
	defer a.follow.Unlock()
	a.mu.Lock()
	screens := slices.Clone(a.screens)
	launcher := a.launcher
	a.mu.Unlock()
	if len(screens) == 0 || launcher == nil {
		return errors.New("Écrans indisponibles.")
	}
	for id, outputs := range changes {
		if _, ok := environments.Find(id); !ok {
			return errors.New("Îlot inconnu.")
		}
		if len(outputs) == 0 {
			return errors.New("Choisissez au moins un écran.")
		}
		for i, output := range outputs {
			if slices.Contains(outputs[:i], output) || !slices.ContainsFunc(screens, func(s bar.Screen) bool { return s.Name == output }) {
				return errors.New("Écran inconnu.")
			}
		}
	}
	return a.applyScreens(screens, screenRefs(screens, changes))
}

// applyScreens saves the screens of several environments, as kept (refs,
// screenRef), and moves those shown. The caller holds a.follow.
func (a *App) applyScreens(screens []bar.Screen, refs map[string][]string) error {
	a.mu.Lock()
	ctx, launcher := a.ctx, a.launcher
	a.mu.Unlock()
	if launcher == nil {
		return errors.New("Écrans indisponibles.")
	}
	// A save failure is reported once; the choice applies anyway.
	var saveErr error
	for id, list := range refs {
		if err := a.Preferences.SetEnvironmentScreens(id, list); err != nil && saveErr == nil {
			saveErr = err
		}
	}
	l, lost := layout(screens, a.chosenScreens(screens), a.screenLimits())
	aside := placeLost(l, bar.Order(screens), lost, a.shownIDs())
	if err := launcher.Set(screens, l); err != nil {
		return agentipc.Tell("screens", "Les écrans n’ont pas pu être réglés. Réessayez.", err)
	}
	// The full interface covers its screen and the veils the others: the
	// environments move once it closes.
	a.mu.Lock()
	full := a.visible && a.view != ViewMini
	if full {
		a.pending, a.pendingAside = l, aside
	}
	a.mu.Unlock()
	if !full {
		if err := a.Environments.SetLayoutAside(ctx, l, aside); err != nil {
			return err
		}
	}
	a.publishAll()
	return saveErr
}

// setPrimaryScreen remembers the screen on output as the primary screen:
// it takes the bar of the computer and the full interface while nothing is
// shown, and the first place of the environments without a choice of
// screens, which move as for a screen plugged in (followScreens).
func (a *App) setPrimaryScreen(output string) error {
	a.mu.Lock()
	i := slices.IndexFunc(a.screens, func(s bar.Screen) bool { return s.Name == output })
	key := ""
	if i >= 0 {
		key = a.screens[i].Key
	}
	a.mu.Unlock()
	if key == "" {
		return errors.New("Écran inconnu.")
	}
	err := a.Preferences.SetPrimaryScreen(key)
	a.followScreens()
	a.publishAll()
	return err
}

// marks numbers the screens from left to right, from 1.
func marks(screens []bar.Screen) []bar.Mark {
	list := make([]bar.Mark, len(screens))
	for i, s := range screens {
		label := s.Label
		if label == "" {
			label = s.Name
		}
		list[i] = bar.Mark{Output: s.Name, Number: i + 1, Label: label, Primary: s.Primary}
	}
	return list
}

// passthrough reports whether the USB devices really go to the VMs.
func (a *App) passthrough() bool {
	host, ok := a.Settings.(*hostsettings.Host)
	return ok && host.Passthrough != nil
}

// barScreens lists the screens of labwc for the bars, each at the size the
// display service gives it (the choice of the person, or the automatic one,
// a layout waiting for confirmation included): the compositor keeps them at
// scale 1 and tells no size.
func (a *App) barScreens() ([]bar.Screen, error) {
	primary := a.Preferences.PrimaryScreen()
	screens, err := bar.Screens(primary, a.lidClosed.Load())
	if err != nil || a.Display == nil {
		return screens, err
	}
	// Kept with the screens too, for the start window: written only when it
	// changed, a choice made before included.
	if primary != "" {
		if err := a.Display.KeepPrimary(primary); err != nil {
			log.Printf("display: primary screen at the computer: %v", err)
		}
	}
	outputs := a.Display.Current().Outputs
	for i := range screens {
		if j := slices.IndexFunc(outputs, func(o display.Output) bool { return o.Name == screens[i].Name }); j >= 0 {
			screens[i].Scale = outputs[j].Scale
		}
	}
	return screens, nil
}

// inputsReturning is the Bluetooth keyboard or mouse that the agent cut for
// another person and that is not back yet, nil without any.
func (a *App) inputsReturning() *bar.Returning {
	if a.Agent == nil {
		return nil
	}
	vm := a.Agent.BluetoothVM()
	if !vm.GetKeyboardReturning() && !vm.GetMouseReturning() {
		return nil
	}
	return &bar.Returning{Keyboard: vm.KeyboardReturning, Mouse: vm.MouseReturning, Late: vm.ReturningLate}
}

// bluetoothOn tells the Bluetooth of the computer present and on, for the
// status capsule of the bars.
func bluetoothOn(s settings.Snapshot) bool { return s.Bluetooth.Present && s.Bluetooth.Enabled }
