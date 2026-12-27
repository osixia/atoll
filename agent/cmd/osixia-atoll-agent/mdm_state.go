package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/firmware"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/journalout"
	"github.com/osixia/atoll/agent/internal/mdmreport"
	"github.com/osixia/atoll/agent/internal/netcert"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/buildinfo"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// mdmStateSources are where osixia-atoll-agent reads its state for its MDM
// (ARCHITECTURE.md 7.3, « Ce que l’ordinateur donne au MDM », « Son
// état »), each read when the state is asked, at an exchange, never
// followed in between: nothing runs for it at rest. What a source cannot
// tell is left out, never guessed; mdmreport checks every text again.
type mdmStateSources struct {
	iso      bool
	policies *policystore.Store
	people   *persons
	// islets are the trusted environments (envlist.List.Entries): the
	// islets of every person, those she added included.
	islets func() []envlist.Entry
	// waits is what the withdrawal of an islet of a person waits for
	// (withdrawals.waitsFor); nil, unknown.
	waits func(id, person string) mdmreportv1.WithdrawalWait
	// erased are the islets a policy had erased, until an exchange took
	// them (envlist.List.Erased, ErasedGiven); nil, none.
	erased func() []envlist.Erased
	// adminCode tells whether an administrator code is set
	// (admin.State.Protected).
	adminCode func() bool
	// adminCodeID is the change that gave it, nil for a code chosen on the
	// computer (admin.CodeID); nil for none.
	adminCodeID func() []byte
	seal        diskSeal
	firmware    firmware.Paths
	// osRelease is the file the system describes itself in.
	osRelease string
	// systemImages are the directories of the images of the system VMs,
	// those given.
	systemImages map[mdmreportv1.SystemVm]string
	// updates is the state of the updates, on our ISO; nil in an added
	// session, whose distribution updates itself.
	updates *isletupdate.State
	// install is the delay to restart in for the update ready
	// (systemInstall.State); nil, or giving nil, none.
	install func() *agentv1.SystemInstall
	// published tells whether the next start tries the version prepared
	// (trialPublished); nil, unknown: once published, always so.
	published func(isletupdate.Boot) bool
	bootID    func() string
	// disk is a folder of the disk whose free space is given: that of the
	// vaults and of the islets.
	disk string
	// lastExchange is when the computer last exchanged with its MDM, kept
	// by its client; nil or zero, never.
	lastExchange func() time.Time
	// journal is the outage of the journal under way, or the last one
	// (journalout.Writer.Last); nil, or giving nil, none.
	journal func() *journalout.Outage
	// authenticated is the authenticated disk; nil, none
	// (authenticated_disk.go).
	authenticated *diskState
	// networkCertificate is the certificate of the computer for the
	// enterprise networks; nil, none.
	networkCertificate *netcert.Computer
	// computerKey is the key of the computer for its own private network;
	// nil, none.
	computerKey *computerVPNKey
	// returned is the last return that took files of the state back; nil,
	// none (state_return.go).
	returned *stateReturned
	now      func() time.Time
}

// mdmState is the state given to the MDM, assembled now.
func (s mdmStateSources) mdmState() *mdmreportv1.DeviceState {
	return mdmreport.State(s.inputs())
}

func (s mdmStateSources) inputs() mdmreport.Inputs {
	in := mdmreport.Inputs{
		Atoll:                buildinfo.Version(),
		System:               systemVersion(s.osRelease),
		SystemImages:         map[mdmreportv1.SystemVm]string{},
		OrganizationRevision: s.policies.MDMRevision(policy.MDMOrganization, ""),
		ComputerRevision:     s.policies.MDMRevision(policy.MDMComputer, ""),
		Protections:          s.protections(),
		People:               s.peopleOf(),
		FreeDiskBytes:        freeBytes(s.disk),
		Update:               s.update(),
		StateReturn:          s.returned.report(),
	}
	for vm, dir := range s.systemImages {
		// The version of the image installed, from its versions file the
		// manifest lists (sysvm.ReadVersions): never what a VM says.
		if v, _, err := sysvm.ReadVersions(filepath.Join(dir, sysvm.Versions)); dir != "" && err == nil {
			in.SystemImages[vm] = v
		}
	}
	if s.updates != nil {
		ages := s.updates.Ages()
		in.SystemUpdated, in.SystemOutdated, in.UpdatesSearched = ages.Updated, ages.Outdated, ages.Searched
	}
	if s.lastExchange != nil {
		in.LastExchange = s.lastExchange()
	}
	if s.journal != nil {
		in.Journal = journalOutage(s.journal())
	}
	if d := s.authenticated; d != nil {
		in.Protections.DiskAuthenticated, in.Protections.DiskAuthenticationAsked = d.authenticated, d.asked.Load()
		in.DiskDamaged = d.damaged.Load()
	}
	if c := s.networkCertificate; c != nil {
		var given []policy.Policy
		for _, p := range s.people.started() {
			given = append(given, s.policies.Effective(p.id))
		}
		in.NetworkCertificate = networkCertificateReport(c, given)
	}
	if s.computerKey != nil {
		in.ComputerVPN = s.computerKey.report()
	}
	return in
}

// protections are those the request of enrollment declares too
// (deviceFacts): Secure Boot and the TPM as the firmware shows them; on
// our ISO, the disk encryption and the strengthened chain as the sealing
// sees them; the administrator code as the administrator mode keeps it.
// An unknown reads as absent.
func (s mdmStateSources) protections() mdmreport.Protections {
	fw := firmware.Read(s.firmware)
	p := mdmreport.Protections{SecureBoot: fw.SecureBoot == firmware.On, TPM: fw.TPM == firmware.On, AdministratorCode: s.adminCode()}
	if s.adminCodeID != nil {
		p.AdministratorCodeID = s.adminCodeID()
	}
	if s.iso {
		const yes = enrollmentv1.DeviceFact_DEVICE_FACT_YES
		disk := diskEncrypted(s.seal)
		p.DiskEncrypted = disk == yes
		p.HardenedChain = strengthenedChain(s.seal, disk) == yes
	}
	return p
}

// peopleOf are the people of the computer, each with whether she ended
// her first start, the revision of her document of the MDM, what the MDM
// knows of her (policystore.Store.MDMOrigin) and her islets.
func (s mdmStateSources) peopleOf() []mdmreport.Person {
	islets := s.islets()
	var erased []envlist.Erased
	if s.erased != nil {
		erased = s.erased()
	}
	var out []mdmreport.Person
	for _, p := range s.people.started() {
		person := mdmreport.Person{ID: p.id, Started: p.started, PolicyRevision: s.policies.MDMRevision(policy.MDMPerson, p.id)}
		person.Local, person.CopiedFrom = s.policies.MDMOrigin(p.id)
		effective := s.policies.Effective(p.id)
		for _, e := range islets {
			if !e.Islet || e.Person != p.id {
				continue
			}
			// An islet without a verified image has no name to give
			// (mdmreport.State gives it unverified).
			named := policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, true)
			islet := mdmreport.Islet{Key: e.Instance, Image: named.Image, Version: e.Version, Imposed: effective.Required(named)}
			if e.Withdraw != "" {
				islet.Withdrawal = &mdmreport.Withdrawal{Reason: withdrawalReason(effective.Refused(named))}
				if s.waits != nil {
					islet.Withdrawal.Waits = s.waits(e.ID, e.Person)
				}
			}
			person.Islets = append(person.Islets, islet)
		}
		for _, x := range erased {
			if x.Person != p.id {
				continue
			}
			named := policy.NamedIslet("", x.Instance, x.Publisher, x.PublisherIslet, true)
			person.Erased = append(person.Erased, mdmreport.Erased{Key: x.Instance, Image: named.Image, Version: x.Version,
				Reason: withdrawalReason(x.Forbidden), At: time.Unix(x.ErasedUnix, 0)})
		}
		out = append(out, person)
	}
	return out
}

func withdrawalReason(forbidden bool) mdmreportv1.WithdrawalReason {
	if forbidden {
		return mdmreportv1.WithdrawalReason_WITHDRAWAL_REASON_FORBIDDEN
	}
	return mdmreportv1.WithdrawalReason_WITHDRAWAL_REASON_NO_LONGER_IMPOSED
}

type personStarted struct {
	id      string
	started bool
}

// started are the people of the computer, of every account, each with
// whether she ended her first start (Welcomed, as New reads it).
func (p *persons) started() []personStarted {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]personStarted, 0, len(p.f.People))
	for _, e := range p.f.People {
		out = append(out, personStarted{id: e.ID, started: e.Start != nil && e.Start.Welcomed})
	}
	return out
}

// update is the update of the system, on our ISO: one prepared that
// failed; one published, installed at the next start, which always tries
// it (ARCHITECTURE.md 13.3, « Prise d’effet »); one prepared whose
// publication did not end, downloaded: a restart would not install it; an
// offer verified, not ready yet, available; none, up to date.
func (s mdmStateSources) update() *mdmreport.Update {
	if s.updates == nil {
		return nil
	}
	b := s.updates.Boot()
	// A return to the version before is not an update.
	if b.From != "" {
		b = isletupdate.Boot{Left: b.Left}
	}
	switch {
	case b.Version != "" && b.Failed:
		return &mdmreport.Update{Status: mdmreportv1.UpdateStatus_UPDATE_STATUS_FAILED, Version: b.Version}
	case b.Trial() && !s.ready(b):
		return &mdmreport.Update{Status: mdmreportv1.UpdateStatus_UPDATE_STATUS_DOWNLOADED, Version: b.Version}
	case b.Trial():
		u := &mdmreport.Update{Status: mdmreportv1.UpdateStatus_UPDATE_STATUS_PENDING, Version: b.Version}
		if b.ReadyUnix > 0 {
			u.Ready = time.Unix(b.ReadyUnix, 0)
		}
		if s.install != nil {
			if i := s.install(); i != nil {
				u.RestartUntil, u.Blocked = time.Unix(i.UntilUnix, 0), i.Blocked
			}
		}
		return u
	}
	if v := s.updates.SystemOffer(); v != "" {
		return &mdmreport.Update{Status: mdmreportv1.UpdateStatus_UPDATE_STATUS_AVAILABLE, Version: v}
	}
	// Left by a return: missing, though not installed again by itself.
	if b.Left != "" {
		return &mdmreport.Update{Status: mdmreportv1.UpdateStatus_UPDATE_STATUS_AVAILABLE, Version: b.Left}
	}
	return nil
}

// ready tells whether b, prepared, only waits for a restart: published for
// its trial, or being tried by this start, its image then renamed by the
// boot loader until the start is confirmed.
func (s mdmStateSources) ready(b isletupdate.Boot) bool {
	return b.ReadyUnix > 0 && (s.published == nil || s.published(b) || b.Version == systemVersion(s.osRelease))
}

// maxOSRelease bounds the description of the system read.
const maxOSRelease = 64 << 10

// systemVersion is the version of the system: that of our image
// (IMAGE_VERSION), else that of the distribution (VERSION_ID); empty
// when unread. mdmreport checks it.
func systemVersion(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var image, distribution string
	lines := bufio.NewScanner(io.LimitReader(f, maxOSRelease))
	for lines.Scan() {
		key, value, ok := strings.Cut(lines.Text(), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		switch key {
		case "IMAGE_VERSION":
			image = value
		case "VERSION_ID":
			distribution = value
		}
	}
	if image != "" {
		return image
	}
	return distribution
}

// freeBytes is the space left on the disk of dir for whoever writes, 0
// when unread.
func freeBytes(dir string) uint64 {
	var fs unix.Statfs_t
	if dir == "" || unix.Statfs(dir, &fs) != nil {
		return 0
	}
	return fs.Bavail * uint64(fs.Bsize)
}
