// Package mdmreport builds what the computer gives its MDM
// (ARCHITECTURE.md 7.3, « Ce que l’ordinateur donne au MDM »): its state at
// each exchange (State) and the events of its audit journal (Event), in the
// closed types of contracts mdmreport/v1, filtered here, at the source,
// before anything leaves: outside Diffusion Restreinte, the islets the
// policies impose alone, the number and the size of the files sent between
// islets without their names, a device without its serial number. Every
// text checked against a closed pattern, or bounded, or left out; nothing
// of « Jamais » has a field to enter by.
package mdmreport

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/files"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// Bounds of what one report carries.
const (
	MaxPeople = 64
	MaxIslets = 256
	// MaxNames and MaxNamesBytes bound the names of the files of one send,
	// in Diffusion Restreinte; the others are counted (names_omitted).
	MaxNames      = 1000
	MaxNamesBytes = 64 << 10
	// MaxSerial bounds a serial number, in characters: that of a USB
	// string descriptor.
	MaxSerial = 126
)

var (
	// version is that of Atoll, of the system and of the images of the
	// system VMs: a digit first, never a word.
	version = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~:-]{0,63}$`)
	image   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}/[a-z0-9][a-z0-9-]{0,63}$`)
)

// Inputs are what osixia-atoll-agent knows of the computer, gathered for
// State; whatever does not pass its pattern is left out.
type Inputs struct {
	// Restricted: the organisation declares a use Diffusion Restreinte.
	Restricted bool
	Atoll      string
	System     string
	// SystemImages is the version of the image of each system VM.
	SystemImages map[mdmreportv1.SystemVm]string
	Update       *Update
	// The revisions applied of the documents, 0 for none.
	OrganizationRevision, ComputerRevision uint64
	Protections                            Protections
	People                                 []Person
	FreeDiskBytes                          uint64
	// LastExchange is zero before the first exchange.
	LastExchange time.Time
}

type Update struct {
	Status        mdmreportv1.UpdateStatus
	Version       string
	DeferredUntil time.Time
}

type Protections struct {
	SecureBoot, HardenedChain, DiskEncrypted, TPM, AdministratorCode bool
}

// Person is a person of the computer, by the identifier the MDM gave her:
// one it did not give is not reported.
type Person struct {
	ID             string
	Started        bool
	PolicyRevision uint64
	Islets         []Islet
}

// Islet is an islet of a person: Key, its entry in the policy; Image, the
// publisher and the name of its signed image; Imposed, by the policy.
type Islet struct {
	Key, Image, Version string
	Imposed             bool
}

// State is « Son état », built from in: outside Diffusion Restreinte, of
// the islets of each person, only those her policy imposes.
func State(in Inputs) *mdmreportv1.DeviceState {
	s := &mdmreportv1.DeviceState{
		Versions:             &mdmreportv1.Versions{Atoll: checked(version, in.Atoll), System: checked(version, in.System)},
		OrganizationRevision: in.OrganizationRevision,
		ComputerRevision:     in.ComputerRevision,
		Protections: &mdmreportv1.Protections{SecureBoot: in.Protections.SecureBoot, HardenedChain: in.Protections.HardenedChain,
			DiskEncrypted: in.Protections.DiskEncrypted, Tpm: in.Protections.TPM, AdministratorCode: in.Protections.AdministratorCode},
		FreeDiskBytes: in.FreeDiskBytes,
	}
	if !in.LastExchange.IsZero() {
		s.LastExchangeUnix = in.LastExchange.Unix()
	}
	for vm, v := range in.SystemImages {
		if _, known := mdmreportv1.SystemVm_name[int32(vm)]; known && vm != mdmreportv1.SystemVm_SYSTEM_VM_UNSPECIFIED && version.MatchString(v) {
			s.Versions.SystemImages = append(s.Versions.SystemImages, &mdmreportv1.SystemImage{Vm: vm, Version: v})
		}
	}
	slices.SortFunc(s.Versions.SystemImages, func(a, b *mdmreportv1.SystemImage) int { return cmp.Compare(a.Vm, b.Vm) })
	if u := in.Update; u != nil && u.Status != mdmreportv1.UpdateStatus_UPDATE_STATUS_UNSPECIFIED {
		if _, known := mdmreportv1.UpdateStatus_name[int32(u.Status)]; known {
			s.Update = &mdmreportv1.SystemUpdate{Status: u.Status, Version: checked(version, u.Version)}
			if u.Status == mdmreportv1.UpdateStatus_UPDATE_STATUS_DEFERRED && !u.DeferredUntil.IsZero() {
				s.Update.DeferredUntilUnix = u.DeferredUntil.Unix()
			}
		}
	}
	for _, p := range in.People {
		if !policy.ValidMDMPerson(p.ID) || len(s.People) == MaxPeople {
			continue
		}
		person := &mdmreportv1.Person{Id: p.ID, Started: p.Started, PolicyRevision: p.PolicyRevision}
		for _, i := range p.Islets {
			if (!i.Imposed && !in.Restricted) || !image.MatchString(i.Image) || len(person.Islets) == MaxIslets {
				continue
			}
			islet := &mdmreportv1.Islet{Image: i.Image, Version: checkedFunc(isletfile.ValidVersion, i.Version), Imposed: i.Imposed}
			// The key of an islet the person added may be a name she
			// chose: only that of the policy is given.
			if i.Imposed {
				islet.Key = checked(policy.InstanceKey, i.Key)
			}
			person.Islets = append(person.Islets, islet)
		}
		slices.SortFunc(person.Islets, func(a, b *mdmreportv1.Islet) int {
			return cmp.Or(cmp.Compare(a.Image, b.Image), cmp.Compare(a.Key, b.Key), cmp.Compare(a.Version, b.Version))
		})
		s.People = append(s.People, person)
	}
	slices.SortFunc(s.People, func(a, b *mdmreportv1.Person) int { return cmp.Compare(a.Id, b.Id) })
	return s
}

func checked(pattern *regexp.Regexp, s string) string {
	if pattern.MatchString(s) {
		return s
	}
	return ""
}

// Event is an event of the audit journal (ARCHITECTURE.md 13.2), one of
// its kinds given.
type Event struct {
	Time     time.Time
	Policy   *PolicyChange
	Admin    mdmreportv1.AdminKind
	FileSend *FileSend
	Device   *Device
}

// PolicyChange is a document changed: Document, policy.MDMOrganization,
// MDMComputer or MDMPerson; Person, the identifier the MDM gave her.
type PolicyChange struct {
	Document string
	Person   string
	By       mdmreportv1.ChangedBy
}

// FileSend is a send between islets, as the journal of the sends keeps it
// (file_send.go): refused before it started, or its outcome; Paths, the
// paths the relay reported, from the source islet.
type FileSend struct {
	Files   uint32
	Bytes   uint64
	Refused bool
	Outcome agentv1.FileSendState_Outcome
	Paths   []string
}

// Device is a device plugged in or paired: its bus and its kind
// (contracts/devices), whether the computer let it be used, and the serial
// number it declares.
type Device struct {
	Bus, Kind string
	Used      bool
	Serial    string
}

var documents = map[string]mdmreportv1.DocumentKind{
	policy.MDMOrganization: mdmreportv1.DocumentKind_DOCUMENT_KIND_ORGANIZATION,
	policy.MDMComputer:     mdmreportv1.DocumentKind_DOCUMENT_KIND_COMPUTER,
	policy.MDMPerson:       mdmreportv1.DocumentKind_DOCUMENT_KIND_PERSON,
}

var buses = map[string]mdmreportv1.DeviceBus{
	devices.BusUSB:       mdmreportv1.DeviceBus_DEVICE_BUS_USB,
	devices.BusBluetooth: mdmreportv1.DeviceBus_DEVICE_BUS_BLUETOOTH,
}

var kinds = map[string]mdmreportv1.DeviceKind{
	devices.KindStorage:   mdmreportv1.DeviceKind_DEVICE_KIND_STORAGE,
	devices.KindSmartcard: mdmreportv1.DeviceKind_DEVICE_KIND_SMARTCARD,
	devices.KindPrinter:   mdmreportv1.DeviceKind_DEVICE_KIND_PRINTER,
	devices.KindKeyboard:  mdmreportv1.DeviceKind_DEVICE_KIND_KEYBOARD,
	devices.KindMouse:     mdmreportv1.DeviceKind_DEVICE_KIND_MOUSE,
	devices.KindNetwork:   mdmreportv1.DeviceKind_DEVICE_KIND_NETWORK,
	devices.KindAudio:     mdmreportv1.DeviceKind_DEVICE_KIND_AUDIO,
	devices.KindCamera:    mdmreportv1.DeviceKind_DEVICE_KIND_CAMERA,
	devices.KindPhone:     mdmreportv1.DeviceKind_DEVICE_KIND_PHONE,
	devices.KindComputer:  mdmreportv1.DeviceKind_DEVICE_KIND_COMPUTER,
	devices.KindAdapter:   mdmreportv1.DeviceKind_DEVICE_KIND_ADAPTER,
	devices.KindDock:      mdmreportv1.DeviceKind_DEVICE_KIND_DOCK,
	devices.KindOther:     mdmreportv1.DeviceKind_DEVICE_KIND_OTHER,
}

// Convert gives e as the MDM is given it, restricted telling whether the
// organisation declares a use Diffusion Restreinte at the time of the
// event; false for an event of no kind, or of a kind unknown.
func Convert(e Event, restricted bool) (*mdmreportv1.AuditEvent, bool) {
	out := &mdmreportv1.AuditEvent{}
	if !e.Time.IsZero() {
		out.TimeUnix = e.Time.Unix()
	}
	switch {
	case e.Policy != nil:
		kind, known := documents[e.Policy.Document]
		if !known {
			return nil, false
		}
		change := &mdmreportv1.PolicyChange{Document: kind, By: e.Policy.By}
		if _, known := mdmreportv1.ChangedBy_name[int32(e.Policy.By)]; !known {
			change.By = mdmreportv1.ChangedBy_CHANGED_BY_UNSPECIFIED
		}
		if kind == mdmreportv1.DocumentKind_DOCUMENT_KIND_PERSON {
			change.Person = checkedFunc(policy.ValidMDMPerson, e.Policy.Person)
		}
		out.Event = &mdmreportv1.AuditEvent_PolicyChange{PolicyChange: change}
	case e.Admin != mdmreportv1.AdminKind_ADMIN_KIND_UNSPECIFIED:
		if _, known := mdmreportv1.AdminKind_name[int32(e.Admin)]; !known {
			return nil, false
		}
		out.Event = &mdmreportv1.AuditEvent_Admin{Admin: &mdmreportv1.AdminOperation{Kind: e.Admin}}
	case e.FileSend != nil:
		out.Event = &mdmreportv1.AuditEvent_FileSend{FileSend: fileSend(*e.FileSend, restricted)}
	case e.Device != nil:
		d := &mdmreportv1.DeviceDecision{Bus: buses[e.Device.Bus], Kind: kinds[e.Device.Kind], Decision: mdmreportv1.Decision_DECISION_REFUSED}
		if e.Device.Used {
			d.Decision = mdmreportv1.Decision_DECISION_USED
		}
		if restricted && validSerial(e.Device.Serial) {
			d.Serial = e.Device.Serial
		}
		out.Event = &mdmreportv1.AuditEvent_Device{Device: d}
	default:
		return nil, false
	}
	return out, true
}

func checkedFunc(valid func(string) bool, s string) string {
	if valid(s) {
		return s
	}
	return ""
}

func fileSend(f FileSend, restricted bool) *mdmreportv1.FileSend {
	out := &mdmreportv1.FileSend{Files: f.Files, Bytes: f.Bytes, Outcome: outcome(f)}
	if !restricted {
		return out
	}
	size := 0
	for _, p := range f.Paths {
		// The name alone, without the folders, which may tell more.
		name := p[strings.LastIndexByte(p, '/')+1:]
		if files.CheckName(name) != nil || len(out.Names) == MaxNames || size+len(name) > MaxNamesBytes {
			out.NamesOmitted++
			continue
		}
		size += len(name)
		out.Names = append(out.Names, name)
	}
	return out
}

func outcome(f FileSend) mdmreportv1.SendOutcome {
	switch {
	case f.Refused:
		return mdmreportv1.SendOutcome_SEND_OUTCOME_REFUSED
	case f.Outcome == agentv1.FileSendState_OUTCOME_SENT:
		return mdmreportv1.SendOutcome_SEND_OUTCOME_SENT
	case f.Outcome == agentv1.FileSendState_OUTCOME_SOURCE_CANCELED || f.Outcome == agentv1.FileSendState_OUTCOME_CANCELED:
		return mdmreportv1.SendOutcome_SEND_OUTCOME_CANCELLED
	case f.Outcome == agentv1.FileSendState_OUTCOME_UNSPECIFIED:
		return mdmreportv1.SendOutcome_SEND_OUTCOME_UNSPECIFIED
	}
	return mdmreportv1.SendOutcome_SEND_OUTCOME_FAILED
}

// Narrow takes out of e what Diffusion Restreinte alone gives: an event
// kept to be sent, filtered when it happened, is narrowed again when the
// organisation no longer declares it at the time of sending, so that
// lifting it lets out no more names nor serial numbers.
func Narrow(e *mdmreportv1.AuditEvent) {
	if f := e.GetFileSend(); f != nil && len(f.Names) != 0 {
		f.NamesOmitted += uint32(len(f.Names))
		f.Names = nil
	}
	if d := e.GetDevice(); d != nil {
		d.Serial = ""
	}
}

// validSerial accepts a serial number of printable ASCII characters,
// without space, MaxSerial at most: one the MDM can show without anything
// of the device passing for something else.
func validSerial(s string) bool {
	if s == "" || len(s) > MaxSerial {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
