// Package mdmreport builds the state the computer gives its MDM at each
// exchange (ARCHITECTURE.md 7.3, « Ce que l’ordinateur donne au MDM »), in
// the closed types of contracts mdmreport/v1: every islet of each person.
// Every text checked against a closed pattern, or bounded, or left out;
// nothing of « Jamais » has a field to enter by. The events of the journal
// are agent/internal/mdmjournal's.
package mdmreport

import (
	"cmp"
	"crypto/x509"
	"encoding/pem"
	"regexp"
	"slices"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"

	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// Bounds of what one report carries.
const (
	MaxPeople = 64
	MaxIslets = 256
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
	Atoll  string
	System string
	// SystemImages is the version of the image of each system VM.
	SystemImages map[mdmreportv1.SystemVm]string
	Update       *Update
	// The revisions applied of the documents, 0 for none.
	OrganizationRevision, ComputerRevision uint64
	Protections                            Protections
	People                                 []Person
	FreeDiskBytes                          uint64
	// The dates that tell how old the system is (isletupdate.Ages), zero for
	// unknown.
	SystemUpdated, SystemOutdated, UpdatesSearched time.Time
	// LastExchange is zero before the first exchange.
	LastExchange time.Time
	// Journal is the outage of the journal under way, or the last one since
	// the start of osixia-atoll-agent; nil without.
	Journal *JournalOutage
	// DiskDamaged: an authenticated disk refused a sector since the start
	// of the computer.
	DiskDamaged bool
	// NetworkCertificate is the certificate of the computer for the
	// enterprise networks, nil while no network asks for it and it has no
	// key.
	NetworkCertificate *NetworkCertificate
	// StateReturn is the last return to the version before that took files
	// of the state back, or left settings of the computer out, until the
	// next update; nil without.
	StateReturn *StateReturn
	// ComputerVPN is the public key of the computer for its own private
	// network, nil without one.
	ComputerVPN *ComputerVPN
}

// ComputerVPN is either its public key, of WireGuard, or the request of its
// certificate, of IKEv2.
type ComputerVPN struct {
	PublicKey []byte
	Request   string
}

// NetworkCertificate is its state, the request of its key, public, and until
// when it holds or held, zero without one.
type NetworkCertificate struct {
	State   mdmreportv1.NetworkCertificateState
	Request string
	Until   time.Time
}

// StateReturn: from the version From to To, at At, the parts of the state
// taken back as To had left them, "computer-left-out" apart.
type StateReturn struct {
	From, To string
	At       time.Time
	Parts    []string
}

// JournalOutage is an outage of the journal: Until zero while it lasts;
// Missing, the lines not written.
type JournalOutage struct {
	Since, Until time.Time
	Missing      int
}

type Update struct {
	Status        mdmreportv1.UpdateStatus
	Version       string
	DeferredUntil time.Time
	// Pending: since when it is ready, the end of the delay to restart, zero
	// without one, and whether it is past, no islet opening.
	Ready, RestartUntil time.Time
	Blocked             bool
}

type Protections struct {
	SecureBoot, HardenedChain, DiskEncrypted, TPM, AdministratorCode bool
	// AdministratorCodeID is the change that gave the administrator code
	// in force, drawn by the computer and confirmed by the MDM; nil for a
	// code chosen on the computer (admin.CodeID).
	AdministratorCodeID []byte
	// DiskAuthenticated: root and data authenticated besides encrypted;
	// DiskAuthenticationAsked: the organization file asks for it.
	DiskAuthenticated, DiskAuthenticationAsked bool
}

// Person is a person of the computer, by the identifier the MDM gave her,
// or, Local, added on the computer, by the one the computer gave her
// (policystore.Store.MDMOrigin); CopiedFrom, the person whose rules of the
// MDM she holds a copy of, as the MDM names her.
type Person struct {
	ID             string
	Started        bool
	PolicyRevision uint64
	Islets         []Islet
	Local          bool
	CopiedFrom     string
	Erased         []Erased
}

// Islet is an islet of a person: Key, its entry in the policy; Image, the
// publisher and the name of its signed image, empty for an islet without
// a verified image, given unverified; Imposed, by the policy; Withdrawal,
// by the policy, not erased yet, nil without.
type Islet struct {
	Key, Image, Version string
	Imposed             bool
	Withdrawal          *Withdrawal
}

// Withdrawal is why the policy withdraws an islet, and what that waits for.
type Withdrawal struct {
	Reason mdmreportv1.WithdrawalReason
	Waits  mdmreportv1.WithdrawalWait
}

// Erased is an islet the policy had erased, named as an Islet.
type Erased struct {
	Key, Image, Version string
	Reason              mdmreportv1.WithdrawalReason
	At                  time.Time
}

var stateParts = map[string]mdmreportv1.StatePart{
	"mdm":        mdmreportv1.StatePart_STATE_PART_MDM,
	"policies":   mdmreportv1.StatePart_STATE_PART_POLICIES,
	"people":     mdmreportv1.StatePart_STATE_PART_PEOPLE,
	"islets":     mdmreportv1.StatePart_STATE_PART_ISLETS,
	"admissions": mdmreportv1.StatePart_STATE_PART_ADMISSIONS,
	"imports":    mdmreportv1.StatePart_STATE_PART_IMPORTS,
	"updates":    mdmreportv1.StatePart_STATE_PART_UPDATES,
	"networks":   mdmreportv1.StatePart_STATE_PART_NETWORKS,
	"settings":   mdmreportv1.StatePart_STATE_PART_SETTINGS,
	"enrollment": mdmreportv1.StatePart_STATE_PART_ENROLLMENT,

	"computer-left-out": mdmreportv1.StatePart_STATE_PART_COMPUTER_LEFT_OUT,
}

// State is « Son état », built from in.
func State(in Inputs) *mdmreportv1.DeviceState {
	s := &mdmreportv1.DeviceState{
		Versions:             &mdmreportv1.Versions{Atoll: checked(version, in.Atoll), System: checked(version, in.System)},
		OrganizationRevision: in.OrganizationRevision,
		ComputerRevision:     in.ComputerRevision,
		Protections: &mdmreportv1.Protections{SecureBoot: in.Protections.SecureBoot, HardenedChain: in.Protections.HardenedChain,
			DiskEncrypted: in.Protections.DiskEncrypted, Tpm: in.Protections.TPM, AdministratorCode: in.Protections.AdministratorCode,
			AdministratorCodeId: in.Protections.AdministratorCodeID,
			DiskAuthenticated:   in.Protections.DiskAuthenticated, DiskAuthenticationAsked: in.Protections.DiskAuthenticationAsked},
		FreeDiskBytes: in.FreeDiskBytes,
		DiskDamaged:   in.DiskDamaged,
	}
	s.LastExchangeUnix = unix(in.LastExchange)
	s.SystemUpdatedUnix, s.SystemOutdatedSinceUnix, s.UpdatesSearchedUnix = unix(in.SystemUpdated), unix(in.SystemOutdated), unix(in.UpdatesSearched)
	if r := in.StateReturn; r != nil {
		s.StateReturn = &mdmreportv1.StateReturn{From: checked(version, r.From), To: checked(version, r.To), AtUnix: unix(r.At)}
		for _, part := range r.Parts {
			if p := stateParts[part]; p != 0 && !slices.Contains(s.StateReturn.Parts, p) {
				s.StateReturn.Parts = append(s.StateReturn.Parts, p)
			}
		}
	}
	if j := in.Journal; j != nil && !j.Since.IsZero() {
		s.JournalOutage = &mdmreportv1.JournalOutage{SinceUnix: j.Since.Unix(), MissingLines: uint64(max(j.Missing, 0))}
		if !j.Until.IsZero() {
			s.JournalOutage.UntilUnix = j.Until.Unix()
		}
	}
	if c := in.NetworkCertificate; c != nil {
		s.NetworkCertificate = &mdmreportv1.NetworkCertificate{State: known(c.State), Request: checkedFunc(validRequest, c.Request), UntilUnix: unix(c.Until)}
	}
	if c := in.ComputerVPN; c != nil {
		switch {
		case len(c.PublicKey) == 32 && c.Request == "":
			s.ComputerVpn = &mdmreportv1.ComputerVpn{Key: &mdmreportv1.ComputerVpn_WireguardPublicKey{WireguardPublicKey: slices.Clone(c.PublicKey)}}
		case len(c.PublicKey) == 0 && validRequest(c.Request):
			s.ComputerVpn = &mdmreportv1.ComputerVpn{Key: &mdmreportv1.ComputerVpn_CertificateRequest{CertificateRequest: c.Request}}
		}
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
			if u.Status == mdmreportv1.UpdateStatus_UPDATE_STATUS_PENDING {
				s.Update.ReadySinceUnix, s.Update.RestartUntilUnix, s.Update.OpeningsBlocked = unix(u.Ready), unix(u.RestartUntil), u.Blocked
			}
		}
	}
	for _, p := range in.People {
		if !policy.ValidMDMPerson(p.ID) || len(s.People) == MaxPeople {
			continue
		}
		person := &mdmreportv1.Person{Id: p.ID, Started: p.Started, PolicyRevision: p.PolicyRevision, Local: p.Local}
		if p.Local {
			person.CopiedFrom = checkedFunc(policy.ValidMDMPerson, p.CopiedFrom)
		}
		for _, i := range p.Islets {
			if len(person.Islets) == MaxIslets {
				break
			}
			islet := &mdmreportv1.Islet{Version: checkedFunc(isletfile.ValidVersion, i.Version)}
			if w := i.Withdrawal; w != nil {
				islet.Withdrawal = &mdmreportv1.IsletWithdrawal{Reason: known(w.Reason), Waits: known(w.Waits)}
			}
			if !image.MatchString(i.Image) {
				// Without a verified image, its key and its name are
				// those the person chose: neither is given.
				islet.Unverified = true
				person.Islets = append(person.Islets, islet)
				continue
			}
			islet.Image, islet.Imposed = i.Image, i.Imposed
			// The key of an islet the person added may be a name she
			// chose: only that of the policy is given.
			if i.Imposed || i.Withdrawal != nil {
				islet.Key = checked(policy.InstanceKey, i.Key)
			}
			person.Islets = append(person.Islets, islet)
		}
		slices.SortFunc(person.Islets, func(a, b *mdmreportv1.Islet) int {
			return cmp.Or(cmp.Compare(a.Image, b.Image), cmp.Compare(a.Key, b.Key), cmp.Compare(a.Version, b.Version), compareBool(a.Unverified, b.Unverified))
		})
		for _, i := range p.Erased {
			if len(person.ErasedIslets) == MaxIslets {
				break
			}
			erased := &mdmreportv1.ErasedIslet{Version: checkedFunc(isletfile.ValidVersion, i.Version), Reason: known(i.Reason), ErasedUnix: unix(i.At)}
			if image.MatchString(i.Image) {
				erased.Image, erased.Key = i.Image, checked(policy.InstanceKey, i.Key)
			} else {
				erased.Unverified = true
			}
			person.ErasedIslets = append(person.ErasedIslets, erased)
		}
		s.People = append(s.People, person)
	}
	slices.SortFunc(s.People, func(a, b *mdmreportv1.Person) int { return cmp.Compare(a.Id, b.Id) })
	return s
}

// validRequest tells a request of certificate in PEM, alone and bounded.
func validRequest(s string) bool {
	if len(s) > 4<<10 {
		return false
	}
	block, rest := pem.Decode([]byte(s))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 || len(block.Headers) != 0 {
		return false
	}
	_, err := x509.ParseCertificateRequest(block.Bytes)
	return err == nil
}

// known is v when its enumeration has it, else unspecified.
func known[E protoreflect.Enum](v E) E {
	if v.Descriptor().Values().ByNumber(v.Number()) == nil {
		var none E
		return none
	}
	return v
}

// unix is t in seconds since 1970, 0 for the zero time.
func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func checked(pattern *regexp.Regexp, s string) string {
	if pattern.MatchString(s) {
		return s
	}
	return ""
}

func checkedFunc(valid func(string) bool, s string) string {
	if valid(s) {
		return s
	}
	return ""
}
