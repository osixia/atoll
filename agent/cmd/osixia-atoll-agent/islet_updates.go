package main

import (
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The new versions of the islets of a publisher in their state of base
// (ARCHITECTURE.md 12.9 and 13.3): osixia-atoll-agent says which islets are in that
// state, keeps what the interface found and decides when it downloads,
// within the policy and the choice of the person, then verifies what was
// downloaded before it lets the interface replace the files.

// maxIsletOffers bounds the offers of one request, maxIsletCatalogs the
// catalogs that bring them (at most one per offer, still bounded by IPC).
const (
	maxIsletOffers   = 64
	maxIsletCatalogs = maxIsletOffers
	// maxIgnoredOfferLogs bounds the lines an offer left out writes to the
	// journal, per request.
	maxIgnoredOfferLogs = 4
	// maxStagedBytes bounds the catalogs kept between the requests of one
	// search: sixteen full requests.
	maxStagedBytes = 16 * agentipc.MaxSize
)

type isletUpdates struct {
	state                       *isletupdate.State
	preparedMu                  sync.Mutex
	runningSlot, runningVersion string
	systemPrepared              string
	// previousMu guards the comparison of the version before with the one
	// running (previous).
	previousMu      sync.Mutex
	comparedVersion string
	comparedOlder   bool
	// confirmed is told once the start of this version is; nil for nothing.
	confirmed func()
	// uncopied tells whether the trial of version stopped only because the
	// state could not be copied, which now can be (trialUncopied); nil in
	// tests.
	uncopied func(version string) bool
	// copied tells whether the copy of the state for a return to version is
	// here, read whole or not (copiedFor); nil in tests.
	copied         func(version string, whole bool) bool
	systemRequired bool
	systemChecked  bool
	// staged are the signed catalogs of a search that do not fit in one
	// request with its offers (agentipc.MaxSize): the interface sends them
	// first, without offers, then the offers with the last catalogs. Only
	// the request of the offers decides, with all of them, verified then.
	// It and any other ACTION_ISLET_UPDATES without catalogs drop them: a
	// search cut in the middle changes nothing, and its catalogs do not
	// mix with the next one. Guarded by islets.mu.
	staged      []*agentv1.SignedCatalog
	stagedBytes int
	// session is the account of the session, whose files only are read.
	session int
	now     func() time.Time
	// started is when osixia-atoll-agent started: the first search waits a
	// little after it (isletupdate.SearchFirst).
	started time.Time

	// mu serializes the verifications of the disks, long, apart from the
	// other requests of the islets.
	mu sync.Mutex
	// running are the islets whose VM runs or is paused, as the interface
	// last told (ACTION_SET_RUNNING); none is replaced while it runs.
	runningMu sync.Mutex
	running   []string
}

func (u *isletUpdates) setRunning(ids []string) {
	u.runningMu.Lock()
	u.running = slices.Clone(ids)
	u.runningMu.Unlock()
}

func (u *isletUpdates) isRunning(id string) bool {
	u.runningMu.Lock()
	defer u.runningMu.Unlock()
	return slices.Contains(u.running, id)
}

func (u *isletUpdates) clock() time.Time {
	if u.now != nil {
		return u.now()
	}
	return time.Now()
}

var (
	errIsletOffer       = errors.New("Cette nouvelle version d’îlot n’est pas valide.")
	errIsletRunning     = errors.New("Cet îlot est ouvert : il prendra sa nouvelle version à sa fermeture.")
	errIsletUnavailable = errors.New("Cet îlot est indisponible pour le moment. Réessayez dans un instant.")
	errIsletUsed        = errors.New("Vous avez travaillé dans cet îlot : sa mise à jour le remet à neuf, à demander depuis la page Mises à jour.")
)

// startedAt is started, or now in the tests that leave it.
func (u *isletUpdates) startedAt() time.Time {
	if u.started.IsZero() {
		return u.clock()
	}
	return u.started
}

// drawSearch draws the part at random of the time to the next search.
func drawSearch(span time.Duration) time.Duration {
	if span <= 0 {
		return 0
	}
	return rand.N(span)
}

// The network watcher wakes the interface after this call, so its next
// snapshot already carries the new deadline.
func (u *isletUpdates) internetRestored() {
	if err := u.state.NetworkChanged(u.clock()); err != nil {
		log.Printf("islet updates: could not bring the next search forward: %v", err)
	}
}

func (s *islets) nextSearchUnix() int64 {
	u := s.updates
	return u.state.NextSearch(u.startedAt(), s.computerNow()).Unix()
}

// overdue tells whether the oldest version offered reached the age after
// which its download no longer waits (updateMaxAge), or that it cannot be
// told.
func (u *isletUpdates) overdue(c policy.Computer) bool {
	p, err := u.state.Current(u.clock(), c)
	return err != nil || p.Overdue
}

// planOf is the plan p for the interface, with when to search next.
func (s *islets) planOf(p isletupdate.Plan) *agentv1.IsletUpdatePlan {
	out := planResponse(p)
	s.updates.preparedMu.Lock()
	out.SystemPrepared = s.updates.systemPrepared
	if s.updates.systemRequired {
		u := s.updates
		u.observeTrial()
		b := u.state.Boot()
		if b.Returning() {
			// Its slot is that of the next version too: after the restart.
			out.SystemOffer = ""
			if !b.Withdrawn && b.Slot != u.runningSlot {
				out.SystemReturn = b.Version
			}
		}
		out.SystemPrevious, _ = u.previous(context.Background())
		out.SystemLeft = b.Left
		if b.Failed {
			out.SystemFailed, out.SystemReturnFailed = b.Version, b.From != ""
			out.SystemPrepared = ""
		} else if out.SystemPrepared != "" && (b.Version != out.SystemPrepared || !trialPublished(b)) {
			out.SystemPrepared = ""
		}
	}
	s.updates.preparedMu.Unlock()
	out.NextSearchUnix = s.nextSearchUnix()
	return out
}

func planResponse(p isletupdate.Plan) *agentv1.IsletUpdatePlan {
	decision := map[isletupdate.Decision]agentv1.IsletUpdatePlan_Decision{
		isletupdate.None: agentv1.IsletUpdatePlan_DECISION_NONE, isletupdate.Download: agentv1.IsletUpdatePlan_DECISION_DOWNLOAD,
		isletupdate.Ask: agentv1.IsletUpdatePlan_DECISION_ASK, isletupdate.Deferred: agentv1.IsletUpdatePlan_DECISION_DEFERRED,
	}[p.Decision]
	out := &agentv1.IsletUpdatePlan{SystemOffer: p.SystemOffer, Decision: decision, Overdue: p.Overdue, Deferrable: p.Deferrable,
		DownloadDeferral: uint32(p.Rules.DownloadDeferral), MaxAge: uint32(p.Rules.MaxAge), CheckHours: uint32(p.Rules.CheckHours)}
	if !p.DeferredUntil.IsZero() {
		out.DeferredUntilUnix = p.DeferredUntil.Unix()
	}
	return out
}

// islets answers ACTION_ISLET_UPDATES: the islets in their state of base;
// with offers, what to do with them, each offer checked against them and
// the catalogs of the request, after those staged before; with catalogs
// alone, it stages them for the request of the offers (isletUpdates.staged).
func (s *islets) isletUpdates(r *agentv1.Request) ([]*agentv1.IsletUpdateCandidate, *agentv1.IsletUpdatePlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.updates
	catalogs := r.IsletCatalogs
	if len(r.IsletUpdateOffers) == 0 && len(r.IsletCatalogs) > 0 {
		if err := u.stage(r.IsletCatalogs); err != nil {
			return nil, nil, err
		}
	} else {
		catalogs = slices.Concat(u.staged, r.IsletCatalogs)
		u.staged, u.stagedBytes = nil, 0
	}
	if err := u.state.Check(); err != nil {
		return nil, nil, err
	}
	var candidates []*agentv1.IsletUpdateCandidate
	entries := map[string]envlist.Entry{}
	p := s.policyNow()
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	for _, e := range s.trusted.Entries() {
		if len(isletupdate.PublisherKey(e, keys)) == 0 {
			continue
		}
		switch {
		case e.InBaseState():
			candidates = append(candidates, &agentv1.IsletUpdateCandidate{Environment: e.ID, Publisher: e.Publisher, PublisherIslet: e.PublisherIslet, Version: e.Version, Tag: followedTag(p, e)})
			entries[e.ID] = e
		case e.Used():
			// Only a renewal imposed by the policy joins the automatic plan.
			// A manual renewal remains a separate explicit request.
			imposed, backup, fixed, _ := p.RenewOf(policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, true))
			candidates = append(candidates, &agentv1.IsletUpdateCandidate{Environment: e.ID, Publisher: e.Publisher, PublisherIslet: e.PublisherIslet, Version: e.Version, Used: true, Tag: followedTag(p, e),
				RenewImposed: imposed, RenewBackup: backup, RenewBackupImposed: fixed})
			if imposed {
				entries[e.ID] = e
			}
		}
	}
	if len(r.IsletUpdateOffers) == 0 {
		plan, err := u.state.Current(u.clock(), s.computerNow())
		if err != nil {
			return nil, nil, err
		}
		return candidates, s.planOf(plan), nil
	}
	if len(r.IsletUpdateOffers) > maxIsletOffers {
		return nil, nil, errIsletOffer
	}
	// An offer that does not hold is left out alone, noted in the journal,
	// what was seen of its islet kept as it was: one catalog older or not
	// valid, on a key for instance, does not stop the search of the other
	// islets (ARCHITECTURE.md 12.9).
	var offers []isletupdate.Offer
	var kept []string
	ignored := 0
	for _, o := range r.IsletUpdateOffers {
		if o == nil {
			continue
		}
		e, ok := entries[o.Environment]
		reason := error(nil)
		switch {
		case !ok:
			reason = errors.New("not an islet in its state of base")
		case o.Size < 0:
			reason = errors.New("negative size")
		case slices.ContainsFunc(offers, func(x isletupdate.Offer) bool { return x.Environment == o.Environment }):
			reason = errors.New("offered twice")
		default:
			version, _, err := s.offered(e, catalogs, p, e.Used())
			if err == nil && version != o.Version {
				err = errors.New("not the version its tag names")
			}
			reason = err
		}
		if reason != nil {
			if ignored < maxIgnoredOfferLogs {
				log.Printf("islet updates: offer for %.64q ignored: %v", o.Environment, reason)
			}
			ignored++
			kept = append(kept, o.Environment)
			continue
		}
		offers = append(offers, isletupdate.Offer{Environment: o.Environment, Version: o.Version, Size: o.Size})
	}
	if ignored > maxIgnoredOfferLogs {
		log.Printf("islet updates: %d more offers ignored", ignored-maxIgnoredOfferLogs)
	}
	plan, err := u.state.Plan(u.clock(), s.computerNow(), offers, kept...)
	if err != nil {
		return nil, nil, err
	}
	return candidates, s.planOf(plan), nil
}

// stage keeps the catalogs for the request of the offers, within
// maxIsletCatalogs and maxStagedBytes; beyond, it drops all of them.
func (u *isletUpdates) stage(catalogs []*agentv1.SignedCatalog) error {
	size := u.stagedBytes
	for _, c := range catalogs {
		if c != nil {
			size += len(c.Catalog) + len(c.Signature)
		}
	}
	if len(u.staged)+len(catalogs) > maxIsletCatalogs || size > maxStagedBytes {
		u.staged, u.stagedBytes = nil, 0
		return errIsletOffer
	}
	u.staged, u.stagedBytes = append(u.staged, catalogs...), size
	return nil
}

// followedTag is the tag the islet of e follows (ARCHITECTURE.md 12.9,
// « Étiquettes »): that of the policy p, otherwise the one the person chose,
// latest without.
func followedTag(p policy.Policy, e envlist.Entry) string {
	if tag := p.IsletOf(policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, true)).Tag; tag != "" {
		return tag
	}
	if e.Tag != "" {
		return e.Tag
	}
	return catalog.Latest
}

// offered is the version the tag the islet of e follows (followedTag)
// names in one of the catalogs signed, verified here: the first of its
// publisher no older than the one that gave e its version; with the date,
// Unix seconds, of that catalog.
func (s *islets) offered(e envlist.Entry, signed []*agentv1.SignedCatalog, p policy.Policy, renew bool) (string, int64, error) {
	if err := s.updates.state.Check(); err != nil {
		return "", 0, err
	}
	if len(signed) > maxIsletCatalogs {
		return "", 0, errIsletOffer
	}
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	offered := isletupdate.Offered
	if renew {
		offered = isletupdate.OfferedRenewal
	}
	tag := followedTag(p, e)
	err := error(isletupdate.ErrNotOffered)
	for _, c := range signed {
		if c == nil {
			continue
		}
		version, generated, e2 := offered(e, c.Catalog, c.Signature, keys, tag)
		if e2 == nil {
			return version, generated.Unix(), nil
		}
		err = e2
	}
	return "", 0, err
}

// offerRefused is why a new version of an islet is refused, for the person;
// the check that failed goes to the log.
func offerRefused(err error) error {
	var said *agentipc.Error
	if errors.Is(err, isletupdate.ErrState) || errors.Is(err, errIsletOffer) || errors.As(err, &said) {
		return err
	}
	return agentipc.Explain("islet update", errIsletOffer.Error(), err)
}

// updateIslet answers ACTION_UPDATE_ISLET: everything verified here before
// the interface may replace the files of the islet.
func (s *islets) updateIslet(r *agentv1.Request) error {
	u := s.updates
	u.mu.Lock()
	defer u.mu.Unlock()
	entry, ok := s.entry(r.Environment)
	if !ok {
		return errors.New("Îlot inconnu.")
	}
	if u.isRunning(entry.ID) {
		return errIsletRunning
	}
	if r.IsletRenewAutomatic && (!r.IsletRenew || !entry.Used()) {
		return errIsletOffer
	}
	// Asked for, a renewal empties the islet as a reset does.
	emptied := func(e envlist.Entry) error {
		if !r.IsletRenew || r.IsletRenewAutomatic || !e.Used() {
			return nil
		}
		return s.resetRefusal(e)
	}
	if err := emptied(entry); err != nil {
		return err
	}
	// An islet worked in takes a new version only by its renewal, which
	// empties it (ARCHITECTURE.md 12.9, « Îlot utilisé »).
	if !entry.InBaseState() && !r.IsletRenew {
		return errIsletUsed
	}
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	check := isletupdate.Check
	if r.IsletRenew {
		check = isletupdate.CheckRenewal
	}
	want, _, err := s.offered(entry, r.IsletCatalogs, s.policyNow(), r.IsletRenew)
	if err != nil {
		return offerRefused(err)
	}
	m, err := check(entry, r.IsletManifest, r.IsletSignature, keys, want)
	if err != nil {
		return offerRefused(err)
	}
	// The islet a layer is over is the one whose print its signed manifest
	// names: the interface checked that print when it came. Its own
	// manifest, when given, is verified too, and its disk when given.
	if m.From != nil && len(r.IsletBaseManifest) > 0 {
		b, err := isletupdate.CheckParent(m, r.IsletBaseManifest, r.IsletBaseSignature, keys)
		if err != nil {
			return offerRefused(err)
		}
		if r.IsletBaseDiskPath != "" {
			if err := isletupdate.Disk(r.IsletBaseDiskPath, b, u.session); err != nil {
				return offerRefused(err)
			}
		}
	}
	// The disk read here when given; else read already, kept with the
	// images common to the people (ACTION_KEEP_ISLET_IMAGE), its print
	// kept then.
	if r.IsletDiskPath != "" {
		if err := isletupdate.Disk(r.IsletDiskPath, m, u.session); err != nil {
			return offerRefused(err)
		}
		if err := u.state.Verified(m.Disk.SHA256); err != nil {
			return offerRefused(err)
		}
	} else {
		s.mu.Lock()
		err := s.endorseKept(m, r.IsletManifest, r.IsletSignature, entry.Person, keys)
		s.mu.Unlock()
		if err != nil {
			return err
		}
		if !u.state.WasVerified(m.Disk.SHA256) {
			return offerRefused(isletupdate.ErrDisk)
		}
	}
	// Hashing a large disk must not block running notifications or other
	// islets. Recheck identity, activity, tag and current keys under
	// the mutation lock before persisting authorization.
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.entry(entry.ID)
	if !ok || current != entry {
		return errIsletOffer
	}
	if u.isRunning(entry.ID) {
		return errIsletRunning
	}
	// A renewal empties the islet: the interface alone does not tell that
	// nobody works in it.
	if r.IsletRenew {
		release, err := s.managed.holdStopped(entry.ID)
		if err != nil {
			return err
		}
		defer release()
	}
	if err := emptied(current); err != nil {
		return err
	}
	want, generated, err := s.offered(current, r.IsletCatalogs, s.policyNow(), r.IsletRenew)
	if err != nil {
		return offerRefused(err)
	}
	if s.keys != nil {
		keys = s.keys()
	}
	m, err = check(current, r.IsletManifest, r.IsletSignature, keys, want)
	if err != nil {
		return offerRefused(err)
	}
	base := ""
	if m.From != nil {
		base = m.From.SHA256
	}
	prepared := isletupdate.Prepared{From: entry.Version, Version: m.Version, Ephemeral: m.Wishes.Ephemeral, Backups: m.Wishes.Backups, Limits: m.Wishes.Limits, Image: m.Disk.SHA256, Parent: base,
		Renew: r.IsletRenew && current.Used(), Generated: generated}
	if prepared.Renew {
		imposed, backup, fixed, _ := s.policyNow().RenewOf(policy.NamedIslet(current.ID, current.Instance, current.Publisher, current.PublisherIslet, true))
		if r.IsletRenewAutomatic {
			// A policy change during the download must not turn an imposed
			// renewal into a manual one or change which record is kept.
			if !imposed || r.IsletRenewKeep != backup {
				return errIsletOffer
			}
			prepared.Keep = backup
			return offerRefused(u.state.PrepareAutomaticRenewal(entry.ID, prepared, u.clock(), s.computerNow()))
		}
		prepared.Keep = r.IsletRenewKeep
		if fixed {
			prepared.Keep = backup
		}
	}
	return offerRefused(u.state.Prepare(entry.ID, prepared))
}

func (s *islets) computerNow() policy.Computer {
	if s.computer == nil {
		return policy.Computer{}
	}
	return s.computer()
}

func (s *islets) policyNow() policy.Policy {
	if s.applied == nil {
		return policy.Policy{}
	}
	return s.applied()
}

// commitIsletUpdate follows the durable substitution, and is repeatable if its
// acknowledgement was lost. Prepared identity survives an agent restart.
func (s *islets) commitIsletUpdate(id, version string) error {
	u := s.updates
	u.mu.Lock()
	defer u.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := u.state.Check(); err != nil {
		return err
	}
	e, ok := s.entry(id)
	if !ok {
		return errors.New("Îlot inconnu.")
	}
	p, prepared := u.state.Prepared(id)
	if !prepared {
		if e.Version == version && version != "" {
			return nil
		}
		return errIsletOffer
	}
	if !p.Completed || p.Version != version || (e.Version != p.From && e.Version != p.Version) ||
		e.Version == p.Version && (e.Image != p.Image || e.Parent != p.Parent || e.Ephemeral != p.Ephemeral || e.Backups != p.Backups || e.Limits != p.Limits) {
		return errIsletOffer
	}
	// The date of the catalog that offered the version goes first: kept
	// alone after a cut, it only refuses older catalogs (ARCHITECTURE.md 12.9).
	if err := s.trusted.CatalogSeen(id, p.Generated); err != nil {
		return agentipc.Explain("islet update", agentipc.NotSaved, err)
	}
	// Updated preserves Fresh: a late acknowledgement never empties a used
	// disk. A renewal made the disk again: in its state of base.
	if p.Renew && e.Version != p.Version {
		if err := s.trusted.Renewed(id, p.Version, p.Ephemeral, p.Backups, p.Limits, p.Image, p.Parent, p.Keep, u.clock().Unix()); err != nil {
			return err
		}
	} else if e.Version != p.Version {
		if err := s.trusted.Updated(id, p.Version, p.Ephemeral, p.Backups, p.Limits, p.Image, p.Parent); err != nil {
			return err
		}
	}
	if err := u.state.Updated(id); err != nil {
		return err
	}
	auditUpdateDone("islet", id, version)
	// The former image of the islet, and the former version a renewal
	// replaced, unless another islet stands on them (ARCHITECTURE.md
	// 11.2.1): kept as the former version, it still stands.
	left := []string{e.Image, e.Parent}
	if p.Renew && e.Previous != nil {
		left = append(left, e.Previous.Image, e.Previous.Parent)
	}
	go s.releaseImages(left...)
	return nil
}

// The shared schedule accepts a system offer only after verification by
// this agent. A catalogue result cannot stand in for the system search.
func (u *isletUpdates) scheduleSystem(version string, prepared bool) error {
	u.preparedMu.Lock()
	defer u.preparedMu.Unlock()
	if prepared {
		u.systemPrepared = version
		if current := u.state.SystemOffer(); current != version {
			return nil
		}
	}
	b := u.state.Boot()
	if !prepared && b.Version != "" && b.Version == u.systemPrepared && !trialPublished(b) {
		u.systemPrepared = ""
	}
	if version == u.systemPrepared || u.withheld(version) {
		version = ""
	}
	if err := u.state.SetSystem(u.clock(), version); err != nil {
		return err
	}
	if !prepared {
		u.systemChecked = true
	}
	return nil
}

// withheld tells whether version made the computer go back: it never comes
// back by itself, a newer one does (ARCHITECTURE.md 13.3, « Version laissée
// de côté »). One whose trial stopped before it began, the state not copied,
// is not at fault: it waits for the copy to be possible.
func (u *isletUpdates) withheld(version string) bool {
	b := u.state.Boot()
	return b.Withheld(version) && !(b.Left != version && u.uncopied != nil && u.uncopied(version))
}

func (u *isletUpdates) searchEnded(isletsOK bool) bool {
	u.preparedMu.Lock()
	defer u.preparedMu.Unlock()
	ok := isletsOK && (!u.systemRequired || u.systemChecked)
	u.systemChecked = false
	return ok
}
