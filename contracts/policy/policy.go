// Package policy holds the settings an organisation gives through its MDM
// (ARCHITECTURE.md 10.2). Each setting the policy gives is imposed, or a
// default the user may override; the policy may also impose every setting
// it gives at once. Without MDM the station runs standalone: the policy
// gives nothing and the user sets everything. The prototype reads it from a
// file instead of the MDM.
package policy

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Setting is a value of the policy: imposed, or a default the user may
// override.
type Setting[T any] struct {
	Value   T    `json:"value"`
	Imposed bool `json:"imposed,omitempty"`
}

// Policy is the settings the organisation gives; a setting absent is the
// user's alone.
type Policy struct {
	// Imposed imposes every setting the policy gives.
	Imposed bool `json:"imposed,omitempty"`
	// DefaultIslet is the islet that opens on every screen when nothing is
	// shown anywhere, of the person's policy, imposed or proposed, the person
	// choosing hers otherwise.
	DefaultIslet *Setting[IsletRef] `json:"defaultIslet,omitempty"`
	// The home display order may be proposed or independently imposed.
	HomeGroupOrder       *Setting[HomeGroupOrder]       `json:"homeGroupOrder,omitempty"`
	HomeEnvironmentOrder *Setting[HomeEnvironmentOrder] `json:"homeEnvironmentOrder,omitempty"`
	// IsletFilesDisabled refuses the islet files no trusted key signed, on
	// a key or on this computer; a signed one is that of its publisher
	// wherever it comes from (sources.go).
	IsletFilesDisabled bool `json:"isletFilesDisabled,omitempty"`
	// AutomaticBackups is whether the islets save themselves when they
	// close, AutomaticBackupsKept how many such points they keep, each
	// imposed or proposed on its own (backups.go).
	AutomaticBackups     *Setting[bool] `json:"automaticBackups,omitempty"`
	AutomaticBackupsKept *Setting[int]  `json:"automaticBackupsKept,omitempty"`
	// BackupHours are the fewest hours between two automatic backups of the
	// same islet, PortalMinutes the longest the page of a captive portal
	// stays open (person_limits.go).
	BackupHours   *Setting[int] `json:"backupHours,omitempty"`
	PortalMinutes *Setting[int] `json:"portalMinutes,omitempty"`
	// PrepareUpdateKey lets the person copy the system on a key for other
	// computers (ARCHITECTURE.md 13.3); absent, allowed.
	PrepareUpdateKey *Setting[bool] `json:"prepareUpdateKey,omitempty"`
	// FileSending and ClipboardSending are the rules of the sends of files
	// and of copied text between islets (sending.go).
	FileSending      *Setting[Sending] `json:"fileSending,omitempty"`
	ClipboardSending *Setting[Sending] `json:"clipboardSending,omitempty"`
	// USBKindsOff, BluetoothKindsOff, AllowedDevices and DeniedDevices are
	// the rules of the devices for the whole computer, each imposed or
	// absent (devices.go).
	USBKindsOff       *Setting[[]string]      `json:"usbKindsOff,omitempty"`
	BluetoothKindsOff *Setting[[]string]      `json:"bluetoothKindsOff,omitempty"`
	AllowedDevices    *Setting[[]devices.Ref] `json:"allowedDevices,omitempty"`
	DeniedDevices     *Setting[[]devices.Ref] `json:"deniedDevices,omitempty"`
	// Lend is whether a device only the computer can drive may be lent to
	// it by the USB VM (lend.go).
	Lend *Setting[Lend] `json:"lend,omitempty"`
	// Microphone and Speakers let the islets use the microphone and the
	// speakers of the computer at all, beside the setting of each islet:
	// imposed off, none may, whatever the person and the islet choose;
	// proposed, the switch of the person until she chooses. osixia-atoll-agent
	// keeps them (DeviceAccess).
	Microphone *Setting[Permission] `json:"microphone,omitempty"`
	Speakers   *Setting[Permission] `json:"speakers,omitempty"`
	// USB and Camera let the islets receive USB devices, and cameras, at
	// all, as Microphone; osixia-atoll-agent keeps them (DeviceAccess).
	// VPNs are the private networks of the organisation, by their key
	// (orgvpn.go): in the person's policy, which the person may not change.
	VPNs map[string]OrgVPN `json:"vpns,omitempty"`
	// CertificateNotice is when the end of the certificate of this computer
	// in them is told (orgvpn.go), in the person's policy.
	CertificateNotice *CertificateNotice `json:"certificateNotice,omitempty"`
	// WiFiNetworks are the Wi-Fi networks of the organisation, by their key,
	// and CableAccount the way its cables sign in (802.1X), of the computer
	// only (wifi.go).
	WiFiNetworks map[string]Setting[OrgWiFi] `json:"wifiNetworks,omitempty"`
	CableAccount *Setting[EnterpriseAuth]    `json:"cableAccount,omitempty"`
	// VPN are the rights of the person on the private networks (network.go).
	VPN    *Setting[VPNRights]  `json:"vpn,omitempty"`
	USB    *Setting[Permission] `json:"usb,omitempty"`
	Camera *Setting[Permission] `json:"camera,omitempty"`
	// NetworkKinds are the kinds of networks the computer may join, and
	// CaptivePortal its captive portal test, in the person's policy
	// (network.go).
	NetworkKinds  *Setting[NetworkKinds] `json:"networkKinds,omitempty"`
	CaptivePortal *CaptivePortal         `json:"captivePortal,omitempty"`
	// PortalPages lets the page of a captive portal open, on the Wi-Fi as on
	// the cable: imposed off, osixia-atoll-agent closes the network of the captive
	// portal VM and the interface offers no step (network.go).
	PortalPages *Setting[Permission] `json:"portalPages,omitempty"`
	// WiFi, Cable and Bluetooth let the computer use its Wi-Fi, its
	// Ethernet cards and its Bluetooth at all: imposed off, osixia-atoll-agent keeps
	// them off and the person cannot turn them on; both radios off is the
	// airplane mode imposed (network.go).
	WiFi      *Setting[Permission] `json:"wifi,omitempty"`
	Cable     *Setting[Permission] `json:"cable,omitempty"`
	Bluetooth *Setting[Permission] `json:"bluetooth,omitempty"`
	// IsletChanges lets islets and catalogs be added and removed while
	// osixia-atoll-agent runs, in the administrator mode when the computer has its
	// code (ARCHITECTURE.md 12.10): imposed off, the computer keeps what it
	// has. osixia-atoll-agent keeps it.
	IsletChanges *Setting[Permission] `json:"isletChanges,omitempty"`
	// IsletCopies lets the person copy an islet as it is now, frozen as an
	// image on this computer (ARCHITECTURE.md 12.11), beside the setting of
	// each instance: imposed off, none may be copied, a frozen image escaping
	// the updates of the organisation.
	IsletCopies *Setting[Permission] `json:"isletCopies,omitempty"`
	// IsletResets and IsletRemovals let the person reset an islet, and
	// remove one, two rights apart (ARCHITECTURE.md 11.2), beside the
	// settings of each instance and what the file of the islet forbids
	// (isletfile.Limits): imposed off, no islet may be.
	IsletResets   *Setting[Permission] `json:"isletResets,omitempty"`
	IsletRemovals *Setting[Permission] `json:"isletRemovals,omitempty"`
	// IsletGraphics3D applies to all Linux AMD64 islets (Graphics3DOf).
	IsletGraphics3D *Setting[bool] `json:"isletGraphics3d,omitempty"`
	// IsletSecureBoot starts every Linux islet of the person under Secure
	// Boot (Islet.SecureBoot, SecureBootOf): imposed on, no islet starts
	// without it, whatever its own entry says.
	IsletSecureBoot *Setting[bool] `json:"isletSecureBoot,omitempty"`
	// BatteryPercentage, WavesHidden, WavesStill and HomeCards are the
	// appearance of the
	// interface (appearance.go). The theme and the night mode are the
	// person's alone (decided on 18 November 2026).
	BatteryPercentage *Setting[bool] `json:"batteryPercentage,omitempty"`
	// WavesHidden: the waves are not drawn; WavesStill: they no longer drift.
	WavesHidden *Setting[bool]   `json:"wavesHidden,omitempty"`
	WavesStill  *Setting[bool]   `json:"wavesStill,omitempty"`
	HomeCards   *Setting[string] `json:"homeCards,omitempty"`
	// The keyboard, mouse and touchpad, option by option, PowerProfile,
	// VoiceEnhancement and
	// ReducedUSBAudio (the jacks and the built-in devices before the USB
	// ones, for the sound and the microphone) are settings of the computer
	// (computer.go).
	KeyboardLayout      *Setting[string]         `json:"keyboardLayout,omitempty"`
	KeyboardRepeat      *Setting[KeyboardRepeat] `json:"keyboardRepeat,omitempty"`
	PointerLeftHanded   *Setting[bool]           `json:"pointerLeftHanded,omitempty"`
	PointerSpeed        *Setting[float64]        `json:"pointerSpeed,omitempty"`
	NaturalScroll       *Setting[bool]           `json:"naturalScroll,omitempty"`
	PointerAcceleration *Setting[bool]           `json:"pointerAcceleration,omitempty"`

	TouchpadTapToClick         *Setting[bool] `json:"touchpadTapToClick,omitempty"`
	TouchpadDisableWhileTyping *Setting[bool] `json:"touchpadDisableWhileTyping,omitempty"`
	TouchpadDisableWithMouse   *Setting[bool] `json:"touchpadDisableWithMouse,omitempty"`

	OptimizeOnBattery *Setting[bool]   `json:"optimizeOnBattery,omitempty"`
	PowerProfile      *Setting[string] `json:"powerProfile,omitempty"`
	VoiceEnhancement  *Setting[bool]   `json:"voiceEnhancement,omitempty"`
	// ScreenOff is the minutes of inactivity before the screens turn off,
	// 0 for never.
	ScreenOff *Setting[int] `json:"screenOff,omitempty"`
	// The delays of the lock, in minutes, each usual and for a public
	// place: the lid closed before it locks, without a key nor a click
	// before it locks, locked before it turns off, and the longest « Rester
	// allumé » lasts; imposed, the longest the person may choose (lock.go).
	LidLock         *Setting[int] `json:"lidLock,omitempty"`
	LidLockPublic   *Setting[int] `json:"lidLockPublic,omitempty"`
	IdleLock        *Setting[int] `json:"idleLock,omitempty"`
	IdleLockPublic  *Setting[int] `json:"idleLockPublic,omitempty"`
	LockOff         *Setting[int] `json:"lockOff,omitempty"`
	LockOffPublic   *Setting[int] `json:"lockOffPublic,omitempty"`
	StayAwake       *Setting[int] `json:"stayAwake,omitempty"`
	StayAwakePublic *Setting[int] `json:"stayAwakePublic,omitempty"`
	// PublicPlace proposes or imposes automatic activation: PublicNever, PublicOffsite or PublicAlways (lock.go).
	PublicPlace     *Setting[string] `json:"publicPlace,omitempty"`
	ReducedUSBAudio *Setting[bool]   `json:"reducedUsbAudio,omitempty"`
	// AskDevices: a device plugged in or connected waits for the person's
	// choice instead of going by itself to an islet (ARCHITECTURE.md 10.4).
	AskDevices *Setting[bool] `json:"askDevices,omitempty"`
	// ScreenReader, ScreenReaderSpeed, HighContrast and StartupSound are the
	// accessibility (accessibility.go).
	ScreenReader      *Setting[bool] `json:"screenReader,omitempty"`
	ScreenReaderSpeed *Setting[int]  `json:"screenReaderSpeed,omitempty"`
	HighContrast      *Setting[bool] `json:"highContrast,omitempty"`
	StartupSound      *Setting[bool] `json:"startupSound,omitempty"`
	// PINMin and CodeMin are the fewest characters of a new code of
	// unlocking, a PIN (and the code given to a security key without one)
	// and a long code; SecurityKey, imposed true, leaves the security key
	// alone to choose (vault.go).
	PINMin      *Setting[int]  `json:"pinMin,omitempty"`
	CodeMin     *Setting[int]  `json:"codeMin,omitempty"`
	SecurityKey *Setting[bool] `json:"securityKey,omitempty"`
	// Welcome shows the welcome of the first start (vault.go), off for an
	// organisation that wants none: the steps that ask something remain.
	Welcome *Setting[bool] `json:"welcome,omitempty"`
	// Islets gives settings to islets, each named as every computer knows
	// it (islets.go).
	Islets map[string]Islet `json:"islets,omitempty"`
	// Archipelagos gives settings to archipelagos of the policy, by their key
	// (archipelagos.go).
	Archipelagos map[string]Archipelago `json:"archipelagos,omitempty"`
	// Catalogs are the private catalogs the organisation gives the person,
	// by their publisher, each with her token (catalogs.go).
	Catalogs map[string]PrivateCatalog `json:"catalogs,omitempty"`
	// Lifted and Locked are the marks of the locks of the MDM (mdm.go).
	Lifted []string        `json:"lifted,omitempty"`
	Locked map[string]Lock `json:"locked,omitempty"`
}

// Organization is the configuration of the organisation of this computer
// (ARCHITECTURE.md 2.1 and 8.1), the same on all its computers, one per
// computer, a personal one too; empty while nobody gave it. Set by its
// MDM, or by the local administrator; never in the policy of a person. Its
// name, and its logo as an image of its own, a PNG or SVG data URL, which
// the interface shows in an image element only, where an SVG runs no
// script.
type Organization struct {
	Name string `json:"name,omitempty"`
	Logo string `json:"logo,omitempty"`
	// Support is whom the person calls for help, shown by the window
	// Assistance; nil without.
	Support *Support `json:"support,omitempty"`
	// PublicCatalogs lists the public catalogs trusted on this computer
	// when the organisation supplies them (sources.go).
	PublicCatalogs []OrganizationCatalog `json:"publicCatalogs,omitempty"`
	// RevokedKeys are publisher keys the organisation revoked, in
	// hexadecimal, beside those of this build (contracts/distribution); it
	// can add some, never trust again one this build revoked
	// (ARCHITECTURE.md 12.9).
	RevokedKeys []string `json:"revokedKeys,omitempty"`
	// Background is the picture behind the waves and on the start screen,
	// by the print of its file (files.go), empty for none; BackgroundFixed
	// keeps it for every person, none choosing hers.
	Background      string `json:"background,omitempty"`
	BackgroundFixed bool   `json:"backgroundFixed,omitempty"`
	// Locked is shown by osixia-atoll-agent, with an MDM: every setting of
	// the organisation is its own (mdm.go).
	Locked map[string]Lock `json:"locked,omitempty"`
}

// Support is the help desk of the organisation, in plain text the interface
// shows as text only: its name, when to call, a phone number and an e-mail
// address, each optional but one of them at least.
type Support struct {
	Name  string `json:"name,omitempty"`
	Hours string `json:"hours,omitempty"`
	Phone string `json:"phone,omitempty"`
	Email string `json:"email,omitempty"`
}

// Validate bounds the help desk: plain text without control characters, a
// phone of digits, spaces and + ( ) . - only, an e-mail with one @.
func (s Support) Validate() error {
	fields := []struct {
		value string
		max   int
		name  string
	}{{s.Name, 64, "nom"}, {s.Hours, 120, "horaires"}, {s.Phone, 32, "téléphone"}, {s.Email, 254, "adresse e-mail"}}
	empty := true
	for _, f := range fields {
		if f.value != strings.TrimSpace(f.value) || utf8.RuneCountInString(f.value) > f.max || !utf8.ValidString(f.value) || strings.IndexFunc(f.value, unicode.IsControl) >= 0 {
			return fmt.Errorf("assistance de l’organisation : %s invalide", f.name)
		}
		empty = empty && f.value == ""
	}
	if empty {
		return errors.New("assistance de l’organisation vide")
	}
	if strings.Trim(s.Phone, "0123456789 +().-") != "" {
		return errors.New("assistance de l’organisation : téléphone invalide")
	}
	if s.Email != "" && (strings.Count(s.Email, "@") != 1 || strings.HasPrefix(s.Email, "@") || strings.HasSuffix(s.Email, "@") || strings.ContainsAny(s.Email, " <>\"")) {
		return errors.New("assistance de l’organisation : adresse e-mail invalide")
	}
	return nil
}

// MaxLogo bounds the logo of the organisation, in bytes of its data URL.
const MaxLogo = 128 << 10

// Validate checks the organisation: empty, or named, with its logo, its
// assistance, its public catalogs and its keys revoked.
func (o Organization) Validate() error {
	if err := validateLocks(reflect.TypeFor[Organization](), o.Locked); err != nil {
		return err
	}
	if !isletfile.ValidRevoked(o.RevokedKeys) {
		return errors.New("clés révoquées invalides")
	}
	if o.Background != "" {
		if _, ok := FilePrint(o.Background); !ok {
			return fmt.Errorf("fond d’écran invalide : sha256: et l’empreinte de l’image")
		}
	}
	if o.Name == "" && o.Logo == "" && o.Support == nil && len(o.PublicCatalogs) == 0 {
		return nil
	}
	if name := strings.TrimSpace(o.Name); name == "" || name != o.Name || utf8.RuneCountInString(name) > 64 {
		return errors.New("nom d’organisation invalide")
	}
	if o.Support != nil {
		if err := o.Support.Validate(); err != nil {
			return err
		}
	}
	if err := o.validatePublicCatalogs(); err != nil {
		return err
	}
	return ValidateLogo(o.Logo)
}

// ValidateLogo bounds the embedded image used by policies and local preferences.
func ValidateLogo(logo string) error {
	if logo == "" {
		return nil
	}
	if len(logo) > MaxLogo || !strings.HasPrefix(logo, "data:image/png;base64,") && !strings.HasPrefix(logo, "data:image/svg+xml;base64,") {
		return errors.New("logo d’organisation invalide : une image PNG ou SVG en data URL base64, de 128 Kio au plus")
	}
	return nil
}

// MaxSize bounds a policy in JSON, its logo included: it crosses the local
// API of osixia-atoll-agent, whose messages hold 256 KiB (agentipc.MaxSize).
const MaxSize = 192 << 10

// Load reads the policy from a JSON file; an empty path, or a file that does
// not exist, is the standalone station, without policy.
func Load(path string) (Policy, error) {
	if path == "" {
		return Policy{}, nil
	}
	data, err := readBounded(path)
	if err != nil || data == nil {
		return Policy{}, err
	}
	return Parse(data)
}

// Parse reads a policy strictly: bounded, every field known, nothing after
// it, every value checked.
func Parse(data []byte) (Policy, error) {
	return ParseKeeping(data, Policy{})
}

// ParseShown reads a policy as osixia-atoll-agent shows it to the interface
// (WithoutSecrets): every value checked, a personal network of the
// organisation without its password, which osixia-atoll-agent keeps.
func ParseShown(data []byte) (Policy, error) {
	p, err := ParseKeeping(data, Policy{WiFiNetworks: shownPasswords(data)})
	if err != nil {
		return Policy{}, err
	}
	return p.WithoutSecrets(), nil
}

// ParseKeeping reads a policy the interface sends, giving it the secrets
// of former it could not send back (KeepSecrets), then checks it.
func ParseKeeping(data []byte, former Policy) (Policy, error) {
	var p Policy
	if err := decodeStrict(data, &p, "politique"); err != nil {
		return Policy{}, err
	}
	p = p.KeepSecrets(former)
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Validate checks every value the policy gives.
func (p Policy) Validate() error {
	if err := validateMarks(reflect.TypeFor[Policy](), p.Lifted, p.Locked); err != nil {
		return err
	}
	if err := p.validateLockOff(); err != nil {
		return err
	}
	if p.HomeGroupOrder != nil {
		if err := p.HomeGroupOrder.Value.Validate(); err != nil {
			return err
		}
	}
	if p.HomeEnvironmentOrder != nil {
		if err := p.HomeEnvironmentOrder.Value.Validate(); err != nil {
			return err
		}
	}
	if p.AutomaticBackupsKept != nil {
		if err := ValidateBackupsKept(p.AutomaticBackupsKept.Value); err != nil {
			return err
		}
	}
	if err := p.validateLimits(); err != nil {
		return err
	}
	if p.FileSending != nil {
		if err := p.FileSending.Value.validateGiven(false); err != nil {
			return err
		}
	}
	if p.ClipboardSending != nil {
		if err := p.ClipboardSending.Value.validateGiven(true); err != nil {
			return err
		}
	}
	if d := p.DefaultIslet; d != nil && !d.Value.valid() {
		return errors.New("îlot par défaut invalide")
	}
	if err := p.validateAccessibility(); err != nil {
		return err
	}
	if err := p.validateVault(); err != nil {
		return err
	}
	if err := p.validateDevices(); err != nil {
		return err
	}
	if p.Lend != nil {
		if err := p.Lend.Value.Validate(); err != nil {
			return err
		}
	}
	if err := p.validateIslets(); err != nil {
		return err
	}
	if err := p.validateArchipelagos(); err != nil {
		return err
	}
	if err := p.validateAppearance(); err != nil {
		return err
	}
	if err := p.validateComputer(); err != nil {
		return err
	}
	if err := p.validateOrgVPNs(); err != nil {
		return err
	}
	if err := p.validateOrgWiFis(); err != nil {
		return err
	}
	if err := p.validateCatalogs(); err != nil {
		return err
	}
	if p.CertificateNotice != nil {
		if err := p.CertificateNotice.Validate(); err != nil {
			return err
		}
	}
	if p.CaptivePortal != nil {
		if err := p.CaptivePortal.Validate(); err != nil {
			return err
		}
	}
	return nil
}
