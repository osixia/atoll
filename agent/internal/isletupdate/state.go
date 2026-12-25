package isletupdate

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The state osixia-atoll-agent keeps of the updates of the islets
// (ARCHITECTURE.md 13.3), in a file of root alone: the choice of the person
// between downloading automatically and asking first, until when she put
// off the downloads asked, and the day each new version was first seen,
// from which it becomes overdue. Neither the interface nor the islets write
// it but through the requests osixia-atoll-agent checks.

// maxStateFile bounds the file read back.
const maxStateFile = 64 << 10

// day is the length of a day of the rules.
const day = 24 * time.Hour

// Seen is a new version of an islet, and when it was first seen.
type Seen struct {
	Version   string `json:"version"`
	FirstUnix int64  `json:"firstUnix"`
	Inactive  bool   `json:"inactive,omitempty"`
}

// stateFile is the state of osixia-atoll-agent, at the computer: what keeps an
// update safe (the disks verified, the replacements authorized), never in reach of the person.
type stateFile struct {
	Boot    Boot `json:"boot,omitzero"`
	Version int  `json:"version"`
	// Automatic, Rules, DeferredUntil and PackagesFirstUnix (the system
	// updates of before, now the distribution's) are read from a file of
	// before, and dropped. DownloadAfter is the shared deadline chosen on this computer.
	Automatic     *bool           `json:"automatic,omitempty"`
	Rules         json.RawMessage `json:"rules,omitempty"`
	DeferredUntil int64           `json:"deferredUntil,omitempty"`
	DownloadAfter int64           `json:"downloadAfter,omitempty"`
	// DownloadNow stays set until the batch is gone, whether the person
	// asked to download at once or the deadline was reached.
	DownloadNow       bool  `json:"downloadNow,omitempty"`
	PackagesFirstUnix int64 `json:"packagesFirstUnix,omitempty"`
	System            *Seen `json:"system,omitempty"`
	// MissingUnix is the first sight of the oldest version of the system
	// this computer lacks, kept once that version is prepared and when its
	// trial fails, until one newer starts well (Ages).
	MissingUnix int64           `json:"missingUnix,omitempty"`
	Seen        map[string]Seen `json:"seen,omitempty"`
	// Disks are the prints of the disks read and found as their manifest
	// said (Disk), the most recent last.
	Disks   []string            `json:"disks,omitempty"`
	Pending map[string]Prepared `json:"pending,omitempty"`
	// SearchedUnix is when the last search that ended well was, TriedUnix
	// the last search, ended well or not, NextSearchUnix when the next one
	// is due (ARCHITECTURE.md 13.3, « Quand chercher »): one for the
	// computer, whoever is in session.
	SearchedUnix   int64 `json:"searchedUnix,omitempty"`
	TriedUnix      int64 `json:"triedUnix,omitempty"`
	NextSearchUnix int64 `json:"nextSearchUnix,omitempty"`
}

// maxDisks bounds the prints kept.
const maxDisks = 64

const stateVersion = 1

// Prepared is an authorized replacement, not an installed version.
type Prepared struct {
	Transaction string `json:"transaction,omitempty"`
	Started     bool   `json:"started,omitempty"`
	Completed   bool   `json:"completed,omitempty"`
	From        string `json:"from"`
	Version     string `json:"version"`
	Ephemeral   bool   `json:"ephemeral,omitempty"`
	Backups     bool   `json:"backups,omitempty"`
	// Limits are those of the manifest of the new version.
	isletfile.Limits
	// Image and Parent are the prints of the new version and of the islet
	// it is a layer over (ARCHITECTURE.md 12.9), spelled base before.
	Image  string `json:"image,omitempty"`
	Parent string `json:"base,omitempty"`
	// Renew: an islet worked in, made again over the new version, as the
	// person asked (ARCHITECTURE.md 12.9, « Îlot utilisé »); Keep keeps its
	// former version aside.
	Renew bool `json:"renew,omitempty"`
	Keep  bool `json:"keep,omitempty"`
	// Generated is the date, Unix seconds, of the signed catalog that
	// offered the version, kept with the islet once it has it.
	Generated int64 `json:"generated,omitempty"`
}

var ErrState = errors.New("Les informations des mises à jour ne peuvent pas être vérifiées. Contactez votre assistance.")

// State is the state kept, safe for concurrent use.
type State struct {
	path    string
	mu      sync.Mutex
	f       stateFile
	loadErr error
}

// Offer is a new version the interface found for an islet.
type Offer struct {
	Environment, Version string
	Size                 int64
}

// Decision is what to do with the offers now.
type Decision int

const (
	None Decision = iota
	Download
	Ask
	Deferred
)

// Plan is the decision for the offers, and what the page shows.
type Plan struct {
	SystemOffer   string
	Decision      Decision
	DeferredUntil time.Time
	Overdue       bool
	Deferrable    bool
	// Rules are the rules in force.
	Rules policy.UpdateRules
}

// OpenState refuses a damaged trust history instead of forgetting it.
func OpenState(path string) *State { return openState(path, false) }
func openState(path string, readonly bool) *State {
	s := &State{path: path, f: stateFile{Version: stateVersion}}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) && !readonly {
		// A separate initialization marker distinguishes first use from a lost
		// history. Losing both is indistinguishable from a fresh installation.
		if _, markerErr := os.Lstat(path + ".initialized"); !errors.Is(markerErr, os.ErrNotExist) {
			s.loadErr = ErrState
			return s
		}
		if err := s.save(); err != nil {
			s.loadErr = ErrState
			return s
		}
		if err := s.historyMarker(); err != nil {
			s.loadErr = ErrState
		}
		return s
	}
	if err != nil {
		s.loadErr = ErrState
		return s
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStateFile {
		s.loadErr = ErrState
		return s
	}
	s.loadErr = ErrState
	data, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil || len(data) > maxStateFile {
		return s
	}
	read, err := decodeState(data)
	if err != nil {
		return s
	}
	s.loadErr = nil
	// Old preferences do not take part in the common download schedule.
	read.Automatic, read.Rules, read.DeferredUntil, read.PackagesFirstUnix = nil, nil, 0, 0
	s.f = read
	if readonly {
		return s
	}
	if err := s.historyMarker(); err != nil {
		s.loadErr = ErrState
	}
	return s
}

// decodeState reads the history strictly, every value checked.
func decodeState(data []byte) (stateFile, error) {
	var read stateFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&read) != nil || d.Decode(new(any)) != io.EOF || read.Version != stateVersion || len(read.Seen) > 256 {
		return stateFile{}, ErrState
	}
	if !read.Boot.valid() || read.MissingUnix < 0 {
		return stateFile{}, ErrState
	}
	if read.System != nil && (!installmedia.ValidVersion(read.System.Version) || read.System.Inactive || read.System.FirstUnix <= 0) {
		return stateFile{}, ErrState
	}
	for env, seen := range read.Seen {
		if !isletfile.ValidVersion(seen.Version) || seen.FirstUnix <= 0 || len(env) > 64 {
			return stateFile{}, ErrState
		}
	}
	if len(read.Disks) > maxDisks {
		return stateFile{}, ErrState
	}
	for _, d := range read.Disks {
		if len(d) != 64 || strings.Trim(d, "0123456789abcdef") != "" {
			return stateFile{}, ErrState
		}
	}
	if len(read.Pending) > 64 {
		return stateFile{}, ErrState
	}
	for id, p := range read.Pending {
		if id == "" || len(id) > 64 || !isletfile.ValidVersion(p.From) || !isletfile.ValidVersion(p.Version) || p.From == p.Version || p.Transaction != "" && (len(p.Transaction) != 32 || strings.Trim(p.Transaction, "0123456789abcdef") != "") || (p.Started && p.Transaction == "" || p.Completed && !p.Started) {
			return stateFile{}, ErrState
		}
	}
	return read, nil
}

// save writes the state atomically, readable by root alone.
func (s *State) save() error {
	return agentipc.Explain("islet updates: state", agentipc.NotSaved, s.writeFile())
}

func (s *State) writeFile() error {
	if s.loadErr != nil {
		return s.loadErr
	}
	b, err := json.Marshal(s.f)
	if err != nil {
		return err
	}
	if len(b) > maxStateFile {
		return errors.New("update state too large")
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".updates-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Check reports lost or unreadable trust history without rewriting it.
func (s *State) Check() error { s.mu.Lock(); defer s.mu.Unlock(); return s.loadErr }

// Mentions tells whether the history, read, still names the islet id: a
// version seen or a replacement prepared for it. An unreadable history
// names none; an identifier is drawn at random anyway (envlist.Add).
func (s *State) Mentions(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return false
	}
	_, seen := s.f.Seen[id]
	_, pending := s.f.Pending[id]
	return seen || pending
}

// Prepare persists authorization without changing the installed version.
func (s *State) Prepare(id string, p Prepared) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prepare(id, p)
}

// PrepareAutomaticRenewal checks the exact offer and its deadline under
// the same lock as the authorization. A different batch ready to download
// never authorizes emptying this islet.
func (s *State) PrepareAutomaticRenewal(id string, p Prepared, now time.Time, c policy.Computer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	unavailable := errors.New("La mise à jour automatique de cet îlot n’est pas prévue pour le moment.")
	if seen, ok := s.f.Seen[id]; !ok || !p.Renew || seen.Inactive || seen.Version != p.Version {
		return unavailable
	}
	plan, err := s.decide(now, c, s.f, false)
	if err != nil {
		return err
	}
	if plan.Decision != Download {
		return unavailable
	}
	return s.prepare(id, p)
}

func (s *State) prepare(id string, p Prepared) error {
	if id == "" || len(id) > 64 || !isletfile.ValidVersion(p.From) || !isletfile.ValidVersion(p.Version) || p.From == p.Version {
		return ErrState
	}
	if s.loadErr != nil {
		return s.loadErr
	}
	if old, ok := s.f.Pending[id]; ok {
		a, b := old, p
		a.Transaction, b.Transaction = "", ""
		a.Started, b.Started = false, false
		a.Completed, b.Completed = false, false
		// A newer catalog naming the same version prepares nothing new.
		a.Generated, b.Generated = 0, 0
		if a == b && len(old.Transaction) == 32 {
			return nil
		}
		if old.Started {
			return errors.New("a disk substitution is still pending")
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	p.Transaction, p.Started, p.Completed = hex.EncodeToString(nonce[:]), false, false
	before := s.f.Pending
	next := make(map[string]Prepared, len(before)+1)
	for id, p := range before {
		next[id] = p
	}
	next[id] = p
	if len(next) > 64 {
		return errors.New("too many prepared updates")
	}
	s.f.Pending = next
	if err := s.save(); err != nil {
		s.f.Pending = before
		return err
	}
	return nil
}
func (s *State) Prepared(id string) (Prepared, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.f.Pending[id]
	return p, ok && s.loadErr == nil
}

// Plan remembers the first sighting even when a partial search omits an
// islet. Only offers in this search can authorize a replacement. The
// islets of kept, whose offer was left out as not valid, keep what was
// seen of them as it was: neither offered anew nor withdrawn.
func (s *State) Plan(now time.Time, c policy.Computer, offers []Offer, kept ...string) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.f
	seen := make(map[string]Seen, len(before.Seen))
	for id, old := range before.Seen {
		if !slices.Contains(kept, id) {
			old.Inactive = true
		}
		seen[id] = old
	}
	for _, o := range offers {
		if len(o.Environment) > 64 || !isletfile.ValidVersion(o.Version) || now.Unix() <= 0 {
			return Plan{}, ErrState
		}
		v := before.Seen[o.Environment]
		if v.Version != o.Version {
			v = Seen{Version: o.Version, FirstUnix: now.Unix()}
		}
		v.Inactive = false
		seen[o.Environment] = v
	}
	if len(seen) > 256 {
		return Plan{}, ErrState
	}
	changed := !maps.Equal(before.Seen, seen)
	if changed {
		if before.System == nil && (!activeOffers(seen) || !activeOffers(before.Seen)) {
			s.f.DownloadAfter, s.f.DownloadNow = 0, false
		}
		s.f.Seen = seen
	}
	return s.decide(now, c, before, changed)
}

func activeOffers(seen map[string]Seen) bool {
	for _, offer := range seen {
		if !offer.Inactive {
			return true
		}
	}
	return false
}

// decide runs under the state lock. Record a reached deadline with any
// change of offers before allowing a download, even after a clock rollback.
func (s *State) decide(now time.Time, c policy.Computer, before stateFile, changed bool) (Plan, error) {
	if s.loadErr != nil {
		s.f = before
		return Plan{}, s.loadErr
	}
	p := s.plan(now, c)
	if p.Decision == Download && !s.f.DownloadNow {
		s.f.DownloadNow = true
		changed = true
	}
	if changed {
		if err := s.save(); err != nil {
			s.f = before
			return Plan{}, err
		}
	}
	return p, nil
}

func (s *State) plan(now time.Time, c policy.Computer) Plan {
	rules := c.Updates()
	plan := Plan{Rules: rules}
	var oldest time.Time
	var systemFirst time.Time
	if offer := s.f.System; offer != nil {
		plan.SystemOffer = offer.Version
		systemFirst = time.Unix(offer.FirstUnix, 0)
	}
	for _, v := range s.f.Seen {
		if v.Inactive {
			continue
		}
		first := time.Unix(v.FirstUnix, 0)
		if oldest.IsZero() || first.Before(oldest) {
			oldest = first
		}
	}
	var noticeEnds time.Time
	if !oldest.IsZero() {
		noticeEnds = oldest.Add(time.Duration(c.DownloadNoticeMinutes()) * time.Minute)
	}
	if !systemFirst.IsZero() {
		if oldest.IsZero() || systemFirst.Before(oldest) {
			oldest = systemFirst
		}
		if noticeEnds.IsZero() || systemFirst.Add(time.Hour).Before(noticeEnds) {
			noticeEnds = systemFirst.Add(time.Hour)
		}
	}
	if oldest.IsZero() {
		return plan
	}
	deadline := oldest.Add(time.Duration(rules.MaxAge) * day)
	if s.f.System != nil && s.f.Boot.Since > 0 {
		since := time.Unix(s.f.Boot.Since, 0)
		deadline = minTime(deadline, since.Add(time.Duration(rules.MaxAge)*day))
		if now.Before(since) || now.Before(systemFirst) {
			deadline = now
		}
	}
	plan.Overdue = !now.Before(deadline)
	plan.Decision = Download
	if plan.Overdue || rules.DownloadDeferral == 0 || s.f.DownloadNow {
		return plan
	}
	noticeEnds = minTime(noticeEnds, deadline)
	if s.f.DownloadAfter != 0 {
		// Lowering an administrative limit can shorten an existing report.
		until := minTime(time.Unix(s.f.DownloadAfter, 0), minTime(deadline, noticeEnds.Add(time.Duration(rules.DownloadDeferral)*day)))
		if now.Before(until) {
			plan.Decision, plan.DeferredUntil = Deferred, until
			return plan
		}
	}
	if now.Before(noticeEnds) {
		plan.Decision, plan.DeferredUntil, plan.Deferrable = Ask, noticeEnds, true
	}
	return plan
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// SystemOffer reads the offered system version without deciding a download.
func (s *State) SystemOffer() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f.System == nil {
		return ""
	}
	return s.f.System.Version
}

// Ages are the dates that tell how old the system is, zero for unknown:
// Updated, its last update started well, or its installation; Outdated,
// the first sight of the oldest version it lacks; Searched, the last
// search that ended well.
type Ages struct{ Updated, Outdated, Searched time.Time }

func (s *State) Ages() Ages {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := func(unix int64) time.Time {
		if unix <= 0 {
			return time.Time{}
		}
		return time.Unix(unix, 0)
	}
	a := Ages{Updated: at(s.f.Boot.Since), Searched: at(s.f.SearchedUnix)}
	a.Outdated = at(s.f.MissingUnix)
	// The version a return left is missing too, since then.
	if left := at(s.f.Boot.LeftUnix); !left.IsZero() && (a.Outdated.IsZero() || left.Before(a.Outdated)) {
		a.Outdated = left
	}
	return a
}

// Current decides for the active offers, remembering a reached deadline.
func (s *State) Current(now time.Time, c policy.Computer) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.decide(now, c, s.f, false)
}

// The searches of new versions (ARCHITECTURE.md 13.3, « Quand chercher »):
// SearchFirst after the start of osixia-atoll-agent, the computer first;
// SearchRetry after a search that did not end well, or while a new version
// waits for its islet to close.
const (
	SearchFirst = 2 * time.Minute
	SearchRetry = 15 * time.Minute
	// A return of Internet access can shorten a retry to one minute.
	SearchAfterNetwork = time.Minute
)

// NextSearch is when the next search is due: the one drawn after the last
// search; never later than the frequency of the rules c after the last one
// that ended well, when that comes after the last search (a frequency
// shortened since, not a retry); never before SearchFirst after started.
func (s *State) NextSearch(started time.Time, c policy.Computer) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := started.Add(SearchFirst)
	// Even a change in frequency must leave a minute after a failure.
	if retry := time.Unix(s.f.TriedUnix, 0).Add(SearchAfterNetwork); s.f.TriedUnix > s.f.SearchedUnix && retry.After(first) {
		first = retry
	}
	var next time.Time
	if s.f.NextSearchUnix > 0 {
		next = time.Unix(s.f.NextSearchUnix, 0)
	}
	if s.f.SearchedUnix > 0 {
		due := time.Unix(s.f.SearchedUnix, 0).Add(checkEvery(c))
		if next.IsZero() || due.Before(next) && due.Unix() > s.f.TriedUnix {
			next = due
		}
	}
	if next.Before(first) {
		return first
	}
	return next
}

// Searched keeps how a search ended and draws the next: after the frequency
// of the rules c, a little drawn at random (draw, of a span, gives a
// duration in it) so that the computers of an organisation do not ask all
// at once; after SearchRetry when it did not end well.
func (s *State) Searched(now time.Time, ended bool, c policy.Computer, draw func(time.Duration) time.Duration) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return time.Time{}, s.loadErr
	}
	before := s.f
	next := now.Add(SearchRetry)
	if ended {
		every := checkEvery(c)
		next = now.Add(every - every/20 + draw(every/10))
		s.f.SearchedUnix = now.Unix()
	}
	s.f.TriedUnix, s.f.NextSearchUnix = now.Unix(), next.Unix()
	if !ended && now.Nanosecond() != 0 {
		// Deadlines are in whole seconds. Never round the minute short.
		s.f.TriedUnix++
	}
	if err := s.save(); err != nil {
		s.f = before
		return time.Time{}, err
	}
	return next, nil
}

// NetworkChanged advances a failed search's retry when Internet access
// returns, at most once per failure.
func (s *State) NetworkChanged(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	if s.f.TriedUnix == 0 || s.f.TriedUnix <= s.f.SearchedUnix {
		return nil
	}
	due := max(now.Unix(), s.f.TriedUnix+int64(SearchAfterNetwork/time.Second))
	if s.f.NextSearchUnix <= due {
		return nil
	}
	before := s.f
	s.f.NextSearchUnix = due
	if err := s.save(); err != nil {
		s.f = before
		return err
	}
	return nil
}

// SearchAsked brings the next search forward to now, the MDM asking for it;
// NextSearch keeps its delays after a start and after a failure.
func (s *State) SearchAsked(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	if s.f.NextSearchUnix > 0 && s.f.NextSearchUnix <= now.Unix() {
		return nil
	}
	before := s.f
	s.f.NextSearchUnix = now.Unix()
	if err := s.save(); err != nil {
		s.f = before
		return err
	}
	return nil
}

// checkEvery is the frequency of the searches of the rules c.
func checkEvery(c policy.Computer) time.Duration {
	hours := c.Updates().CheckHours
	if hours <= 0 {
		hours = policy.DefaultUpdateCheckHours
	}
	return time.Duration(hours) * time.Hour
}

// ErrNotDeferrable refuses « Plus tard » when the policy allows no deferral.
var ErrNotDeferrable = errors.New("Les mises à jour ne peuvent pas être reportées sur cet ordinateur.")

// Defer postpones the whole batch once, during its notice window.
func (s *State) Defer(now time.Time, c policy.Computer) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return time.Time{}, s.loadErr
	}
	plan, err := s.decide(now, c, s.f, false)
	if err != nil {
		return time.Time{}, err
	}
	if !plan.Deferrable {
		return time.Time{}, ErrNotDeferrable
	}
	until := now.Add(time.Duration(c.Updates().DownloadDeferral) * day)
	before := s.f.DownloadAfter
	s.f.DownloadAfter = until.Unix()
	until = s.plan(now, c).DeferredUntil
	s.f.DownloadAfter = until.Unix()
	if err := s.save(); err != nil {
		s.f.DownloadAfter = before
		return time.Time{}, err
	}
	return until, nil
}

// DownloadNow ends the notice and any report of the batch: it downloads at
// once. Always allowed: downloading earlier weakens nothing.
func (s *State) DownloadNow(now time.Time, c policy.Computer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	if s.plan(now, c).Decision == None || s.f.DownloadNow {
		return nil
	}
	s.f.DownloadNow = true
	if err := s.save(); err != nil {
		s.f.DownloadNow = false
		return err
	}
	return nil
}

// Verified keeps the print of a disk read and found as its manifest said.
func (s *State) Verified(print string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.f.Disks, print) {
		return nil
	}
	before := s.f.Disks
	disks := append(slices.Clone(before), print)
	if len(disks) > maxDisks {
		disks = disks[len(disks)-maxDisks:]
	}
	s.f.Disks = disks
	if err := s.save(); err != nil {
		s.f.Disks = before
		return err
	}
	return nil
}

// WasVerified tells whether a disk of this print was read and found so.
func (s *State) WasVerified(print string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.f.Disks, print)
}

// Updated forgets the version an islet took: no longer offered, its delay
// ends with it.
func (s *State) Updated(environment string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, seenBefore := s.f.Seen[environment]
	_, pendingBefore := s.f.Pending[environment]
	if !seenBefore && !pendingBefore {
		return s.loadErr
	}
	beforePending := s.f.Pending
	nextPending := make(map[string]Prepared, len(beforePending))
	for id, p := range beforePending {
		if id != environment {
			nextPending[id] = p
		}
	}
	s.f.Pending = nextPending
	before := s.f.Seen
	seen := map[string]Seen{}
	for env, v := range before {
		if env != environment {
			seen[env] = v
		}
	}
	if len(seen) == 0 {
		seen = nil
	}
	s.f.Seen = seen
	if err := s.save(); err != nil {
		s.f.Seen = before
		s.f.Pending = beforePending
		return err
	}
	return nil
}

func (s *State) historyMarker() error {
	path := s.path + ".initialized"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if errors.Is(err, os.ErrExist) {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return ErrState
		}
		return nil
	}
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Begin records that the stopped disk may change before invoking its worker.
func (s *State) Begin(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	p, ok := s.f.Pending[id]
	if !ok || len(p.Transaction) != 32 {
		return ErrState
	}
	if p.Started {
		return nil
	}
	old := p
	p.Started = true
	s.f.Pending[id] = p
	if err := s.save(); err != nil {
		s.f.Pending[id] = old
		return err
	}
	return nil
}

// WithdrawRenewal forgets the renewal authorized for the islet id and never
// begun, before its disk may take new work: carried out later, it would
// erase what nobody was told of (ARCHITECTURE.md 12.9, « Reprise du
// changement de version »). One begun stays, to be finished.
func (s *State) WithdrawRenewal(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	if p, ok := s.f.Pending[id]; !ok || !p.Renew || p.Started {
		return nil
	}
	before := s.f.Pending
	next := maps.Clone(before)
	delete(next, id)
	s.f.Pending = next
	if err := s.save(); err != nil {
		s.f.Pending = before
		return err
	}
	return nil
}

// Switched records the trusted worker's successful result before the interface
// can acknowledge it. An interface request alone cannot clear the start guard.
func (s *State) Switched(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	p, ok := s.f.Pending[id]
	if !ok || !p.Started {
		return ErrState
	}
	if p.Completed {
		return nil
	}
	old := p
	p.Completed = true
	s.f.Pending[id] = p
	if err := s.save(); err != nil {
		s.f.Pending[id] = old
		return err
	}
	return nil
}

// SetSystem records only a verified offer. Islet catalogue refreshes cannot
// discard it or reset the common deferral. Empty clears the system alone.
func (s *State) SetSystem(now time.Time, version string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	if version != "" && (!installmedia.ValidVersion(version) || now.Unix() <= 0) {
		return ErrState
	}
	old := s.f
	if old.System == nil && version == "" && (old.MissingUnix == 0 || old.Boot.Version != "") || old.System != nil && old.System.Version == version {
		return nil
	}
	if !activeOffers(old.Seen) && (old.System == nil || version == "") {
		s.f.DownloadNow = false
		s.f.DownloadAfter = 0
	}
	s.f.System = nil
	if version != "" {
		s.f.System = &Seen{Version: version, FirstUnix: now.Unix()}
		if s.f.MissingUnix == 0 {
			s.f.MissingUnix = now.Unix()
		}
	} else if s.f.Boot.Version == "" {
		// Neither prepared nor failed: the computer lacks none.
		s.f.MissingUnix = 0
	}
	if err := s.save(); err != nil {
		s.f = old
		return err
	}
	return nil
}
