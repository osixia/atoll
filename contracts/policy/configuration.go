package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/strictjson"
	"io"
	"os"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Computer is the configuration of this computer (ARCHITECTURE.md 2.1 and
// 8.1): what it does before a vault opens, and its hardware, its own even
// among the computers of an organisation; set by the organisation for this
// computer, or by the local administrator. No setting of it is in the
// policy of a person, nor one of theirs in it.
type Computer struct {
	// Export and Import permit the administrator to write a folder on a USB
	// key, and to take one in, its persons and their duplication on this
	// computer included (ARCHITECTURE.md 8.6). Absent: allowed.
	Export          *Setting[bool]   `json:"export,omitempty"`
	Import          *Setting[bool]   `json:"import,omitempty"`
	InventoryNumber *Setting[string] `json:"inventoryNumber,omitempty"`
	// Imposed imposes every setting the configuration gives.
	Imposed bool `json:"imposed,omitempty"`
	// PublicName is the name of the computer, on its screens and for the
	// network and the Bluetooth devices around, imposed or proposed;
	// imposed empty, the neutral name (name.go).
	PublicName *Setting[string] `json:"publicName,omitempty"`
	// Isolation is, by group (network, devices), whether its functions are
	// apart on their system VMs (true) or on the computer, the basic
	// protection (false), imposed or proposed; a group absent stays free
	// (protection.go).
	Isolation *Setting[map[string]bool] `json:"isolation,omitempty"`
	// UpdateDownloadDeferral and UpdateMaxAge are the rules of the updates,
	// in days (updates.go).
	UpdateDownloadDeferral *Setting[int] `json:"updateDownloadDeferral,omitempty"`
	UpdateMaxAge           *Setting[int] `json:"updateMaxAge,omitempty"`
	// UpdateInstallDays are the days to restart in once an update of the
	// system is ready, past which no islet opens; 0 or absent, never.
	UpdateInstallDays *Setting[int] `json:"updateInstallDays,omitempty"`
	// UpdateCheckHours are the hours between two searches of the updates.
	UpdateCheckHours  *Setting[int] `json:"updateCheckHours,omitempty"`
	UpdateBootMinutes *Setting[int] `json:"updateBootMinutes,omitempty"`
	// UpdateReturn permits going back to the version of the system before
	// the last update, on our ISO. Absent: allowed.
	UpdateReturn *Setting[bool] `json:"updateReturn,omitempty"`
	// UpdateSource is where the updates of the system come from, on our ISO
	// (update_source.go). As LocalAdministration, only the signed document
	// of the MDM gives it, locked for everyone. Absent: the source of the
	// installed system.
	UpdateSource *Setting[UpdateSource] `json:"updateSource,omitempty"`
	// AdminMinutes, UpdateDownloadMiB and UpdateNoticeMinutes are bounded
	// choices (computer_limits.go).
	AdminMinutes        *Setting[int] `json:"adminMinutes,omitempty"`
	UpdateDownloadMiB   *Setting[int] `json:"updateDownloadMiB,omitempty"`
	UpdateNoticeMinutes *Setting[int] `json:"updateNoticeMinutes,omitempty"`
	// AdminCodeRequired makes this computer require an administrator code
	// (ARCHITECTURE.md 12.10): without one, no reserved function until it
	// is chosen, and once chosen it is not removed. Absent: not required.
	AdminCodeRequired *Setting[bool] `json:"adminCodeRequired,omitempty"`
	// LocalAdministration false allows no administration on this computer
	// (ARCHITECTURE.md 12.10): the administrator mode does not open there.
	// Only the signed document of the MDM gives it, locked for everyone
	// (LocalizeComputer), so that the MDM can always allow it again. Absent:
	// allowed.
	LocalAdministration *Setting[bool] `json:"localAdministration,omitempty"`
	// SecureJournal turns on the secure journal of this computer, on our
	// ISO (ARCHITECTURE.md 13.2, « Journal sécurisé »): the journal sealed
	// where it is, and a copy of its audit and of its failures to the MDM.
	// Absent: off.
	SecureJournal *Setting[bool] `json:"secureJournal,omitempty"`
	// TimeServers is one setting for the whole computer, including its lock.
	TimeServers *Setting[TimeServers] `json:"timeServers,omitempty"`
	// JournalRetention is the days the journal of the computer keeps an
	// entry, on our ISO (journal_retention.go).
	JournalRetention *Setting[int] `json:"journalRetention,omitempty"`
	// ComputerVPN is the private network of the computer itself
	// (computer_vpn.go): while given, the computer goes out by it alone.
	ComputerVPN *Setting[ComputerVPN] `json:"computerVpn,omitempty"`
	// NetworkCertificate is the certificate of the computer for the
	// enterprise networks that ask for one, in PEM (network_certificate.go).
	NetworkCertificate *Setting[string] `json:"networkCertificate,omitempty"`
	// FixedAddresses are the fixed addresses of the computer
	// (addresses.go), which the MDM alone gives (LocalizeComputer);
	// LocalAddresses false forbids the person to enter one. Absent: allowed.
	FixedAddresses *Setting[[]FixedAddress] `json:"fixedAddresses,omitempty"`
	LocalAddresses *Setting[bool]           `json:"localAddresses,omitempty"`
	// BatteryWarning and BatteryShutdown are the charges, in percent, at
	// which the battery is low and the computer turns off (battery.go).
	BatteryWarning  *Setting[int] `json:"batteryWarning,omitempty"`
	BatteryShutdown *Setting[int] `json:"batteryShutdown,omitempty"`
	// BluetoothBeforeOpening is whether the computer lets the keyboards and
	// mice in by its Bluetooth VM before a vault opens (ARCHITECTURE.md 2.1,
	// « Avant l’ouverture d’un coffre »), on without it.
	BluetoothBeforeOpening *Setting[bool] `json:"bluetoothBeforeOpening,omitempty"`
	// The accessibility of the window of the start, before a person is
	// chosen (ARCHITECTURE.md 10.8): its screen reader, the speed of the
	// voice and its high contrast, imposed or proposed over what was chosen
	// on it; and whether it plays the signature of Osixia Atoll, on
	// without it.
	StartScreenReader *Setting[bool] `json:"startScreenReader,omitempty"`
	StartVoiceSpeed   *Setting[int]  `json:"startVoiceSpeed,omitempty"`
	StartHighContrast *Setting[bool] `json:"startHighContrast,omitempty"`
	StartSound        *Setting[bool] `json:"startSound,omitempty"`
	// StartScreenOff is the minutes the start screen waits without a key or
	// a click before the computer turns off (start_off.go).
	StartScreenOff *Setting[int] `json:"startScreenOff,omitempty"`
	// MemoryReserve is the gibibytes of memory kept for the computer, never
	// given to the islets (memory.go).
	MemoryReserve *Setting[int] `json:"memoryReserve,omitempty"`
	// BlockedModules are the kernel modules forbidden on this computer, on
	// our ISO (modules.go); always applied, the person having no say.
	BlockedModules *Setting[[]string] `json:"blockedModules,omitempty"`
	// HardwareOff are the kinds of hardware cut on this computer, on our
	// ISO, their drivers forbidden with BlockedModules (hardware.go).
	HardwareOff *Setting[[]string] `json:"hardwareOff,omitempty"`
	// Lifted and Locked are the marks of the locks of the MDM (mdm.go).
	Lifted []string        `json:"lifted,omitempty"`
	Locked map[string]Lock `json:"locked,omitempty"`
}

// PublicNameImposed tells whether the person may not change the name of the
// computer.
func (p Computer) PublicNameImposed() bool { return Imposed(p.PublicName, p.Imposed) }

// BluetoothBeforeOpeningOn tells whether the computer lets the keyboards and
// mice in by its Bluetooth VM before a vault opens.
func (p Computer) BluetoothBeforeOpeningOn() bool {
	return p.BluetoothBeforeOpening == nil || p.BluetoothBeforeOpening.Value
}

// Validate checks every value the configuration gives.
func (p Computer) Validate() error {
	if err := validateMarks(reflect.TypeFor[Computer](), p.Lifted, p.Locked); err != nil {
		return err
	}
	if p.InventoryNumber != nil && (len(p.InventoryNumber.Value) > 128 || !utf8.ValidString(p.InventoryNumber.Value) || strings.ContainsFunc(p.InventoryNumber.Value, unicode.IsControl)) {
		return errors.New("Donnez un numéro d’inventaire de 128 caractères au plus, sans caractère de contrôle.")
	}
	if p.PublicName != nil {
		if err := ValidatePublicName(p.PublicName.Value); err != nil {
			return err
		}
	}
	if err := p.validateProtection(); err != nil {
		return err
	}
	if s := p.StartVoiceSpeed; s != nil && !ValidVoiceSpeed(s.Value) {
		return fmt.Errorf("vitesse du lecteur d’écran du démarrage %d invalide : de %d à %d, par %d", s.Value, MinVoiceSpeed, MaxVoiceSpeed, VoiceSpeedStep)
	}
	if err := p.validateBattery(); err != nil {
		return err
	}
	if err := p.validateStartOff(); err != nil {
		return err
	}
	if p.TimeServers != nil {
		if err := p.TimeServers.Value.Validate(); err != nil {
			return err
		}
	}
	if p.UpdateSource != nil {
		if err := p.UpdateSource.Value.Validate(); err != nil {
			return err
		}
	}
	if err := p.validateJournalRetention(); err != nil {
		return err
	}
	if err := p.validateComputerVPN(); err != nil {
		return err
	}
	if err := p.validateNetworkCertificate(); err != nil {
		return err
	}
	if err := p.validateFixedAddresses(); err != nil {
		return err
	}
	if err := p.validateMemoryReserve(); err != nil {
		return err
	}
	if err := p.validateBlockedModules(); err != nil {
		return err
	}
	if err := p.validateHardwareOff(); err != nil {
		return err
	}
	if err := p.validateLimits(); err != nil {
		return err
	}
	return p.validateUpdates()
}

// StartSoundOn tells whether the window of the start plays the signature.
func (p Computer) StartSoundOn() bool { return p.StartSound == nil || p.StartSound.Value }

// ParseComputer reads a configuration of the computer strictly, as Parse a
// policy: bounded, every field known, nothing after it, every value
// checked.
func ParseComputer(data []byte) (Computer, error) {
	var p Computer
	if err := decodeStrict(data, &p, "configuration de l’ordinateur"); err != nil {
		return Computer{}, err
	}
	// Unlimited downloads require an explicit zero. A missing or null
	// integer in a setting also decodes to zero with encoding/json.
	if p.UpdateDownloadMiB != nil && p.UpdateDownloadMiB.Value == 0 {
		var check struct {
			Limit *struct {
				Value *int `json:"value"`
			} `json:"updateDownloadMiB"`
		}
		if err := json.Unmarshal(data, &check); err != nil || check.Limit == nil || check.Limit.Value == nil || *check.Limit.Value != 0 {
			return Computer{}, errors.New("vitesse de téléchargement manquante")
		}
	}
	if err := p.Validate(); err != nil {
		return Computer{}, err
	}
	return p, nil
}

// LoadComputer reads the configuration of the computer from a JSON file;
// a file that does not exist is a computer configured by nobody.
func LoadComputer(path string) (Computer, error) {
	data, err := readBounded(path)
	if err != nil || data == nil {
		return Computer{}, err
	}
	return ParseComputer(data)
}

// ParseOrganization reads a configuration of the organisation strictly, as
// Parse a policy.
func ParseOrganization(data []byte) (Organization, error) {
	var o Organization
	if err := decodeStrict(data, &o, "configuration de l’organisation"); err != nil {
		return Organization{}, err
	}
	if err := o.Validate(); err != nil {
		return Organization{}, err
	}
	return o, nil
}

// LoadOrganization reads the configuration of the organisation from a JSON
// file; a file that does not exist is an organisation nobody gave.
func LoadOrganization(path string) (Organization, error) {
	data, err := readBounded(path)
	if err != nil || data == nil {
		return Organization{}, err
	}
	return ParseOrganization(data)
}

// decodeStrict reads into v a document of at most MaxSize bytes, every
// field known, nothing after it; what names it in the errors.
func decodeStrict(data []byte, v any, what string) error {
	if len(data) > MaxSize {
		return fmt.Errorf("%s trop volumineuse", what)
	}
	if err := strictjson.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s illisible : %w", what, err)
	}
	return nil
}

// readBounded reads path, at most MaxSize bytes and one more to tell it is
// too large; nil without error when it does not exist.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxSize+1))
}

// AdminCodeRequiredOn tells whether this computer requires an administrator
// code.
func (p Computer) AdminCodeRequiredOn() bool {
	return p.AdminCodeRequired != nil && p.AdminCodeRequired.Value
}

// LocalAdministrationClosed tells whether the MDM allows no administration
// on this computer: only for the configuration in force, with its Locked
// (ResolveComputer), a value the MDM did not lock counting for nothing.
func (p Computer) LocalAdministrationClosed() bool {
	return p.LocalAdministration != nil && !p.LocalAdministration.Value && p.Locked[localAdministration] == LockAll
}

// SecureJournalOn tells whether this computer keeps the secure journal.
func (p Computer) SecureJournalOn() bool {
	return p.SecureJournal != nil && p.SecureJournal.Value
}

// ExportAllowed is checked by the agent before it writes a folder on a key.
func (p Computer) ExportAllowed() bool { return p.Export == nil || p.Export.Value }

// ImportAllowed is checked by the agent before it reads a folder, applies
// anything of it, repairs an import or duplicates a person; not for an
// organization file, under rules of its own (ARCHITECTURE.md 8.6).
func (p Computer) ImportAllowed() bool { return p.Import == nil || p.Import.Value }
