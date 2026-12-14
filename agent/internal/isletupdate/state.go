package isletupdate

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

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
}

// stateFile is the state of osixia-atoll-agent, at the computer: what keeps an
// update safe (the disks verified, the replacements authorized), never in reach of the person.
type stateFile struct {
	Version int `json:"version"`
	// Automatic, Rules, DeferredUntil and PackagesFirstUnix (the system
	// updates of before, now the distribution's) are read from a file of
	// before, and dropped. DownloadAfter is the shared deadline chosen on this computer.
	Automatic     *bool           `json:"automatic,omitempty"`
	Rules         json.RawMessage `json:"rules,omitempty"`
	DeferredUntil int64           `json:"deferredUntil,omitempty"`
	DownloadAfter int64           `json:"downloadAfter,omitempty"`
	// DownloadNow: the person asked to download the batch at once
	// (« Télécharger maintenant »), until it is gone.
	DownloadNow       bool            `json:"downloadNow,omitempty"`
	PackagesFirstUnix int64           `json:"packagesFirstUnix,omitempty"`
	Seen              map[string]Seen `json:"seen,omitempty"`
	// Disks are the prints of the disks read and found as their manifest
	// said (Disk), the most recent last.
	Disks   []string            `json:"disks,omitempty"`
	Pending map[string]Prepared `json:"pending,omitempty"`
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
	// Image and Parent are the prints of the new version and of the islet
	// it is a layer over (ARCHITECTURE.md 12.9), spelled base before.
	Image  string `json:"image,omitempty"`
	Parent string `json:"base,omitempty"`
	// Renew: an islet worked in, made again over the new version, as the
	// person asked (ARCHITECTURE.md 12.9, « Îlot utilisé »); Keep keeps its
	// former version aside.
	Renew bool `json:"renew,omitempty"`
	Keep  bool `json:"keep,omitempty"`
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
	Decision      Decision
	DeferredUntil time.Time
	Overdue       bool
	Deferrable    bool
	// Rules are the rules in force.
	Rules policy.UpdateRules
}

// OpenState refuses a damaged trust history instead of forgetting it.
func OpenState(path string) *State {
	s := &State{path: path, f: stateFile{Version: stateVersion}}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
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
	var read stateFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&read) != nil || d.Decode(new(any)) != io.EOF || read.Version != stateVersion || len(read.Seen) > 256 {
		return s
	}
	for env, seen := range read.Seen {
		if !isletfile.ValidVersion(seen.Version) || len(env) > 64 {
			return s
		}
	}
	if len(read.Disks) > maxDisks {
		return s
	}
	for _, d := range read.Disks {
		if len(d) != 64 || strings.Trim(d, "0123456789abcdef") != "" {
			return s
		}
	}
	if len(read.Pending) > 64 {
		return s
	}
	for id, p := range read.Pending {
		if id == "" || len(id) > 64 || !isletfile.ValidVersion(p.From) || !isletfile.ValidVersion(p.Version) || p.From == p.Version || p.Transaction != "" && (len(p.Transaction) != 32 || strings.Trim(p.Transaction, "0123456789abcdef") != "") || (p.Started && p.Transaction == "" || p.Completed && !p.Started) {
			return s
		}
	}
	s.loadErr = nil
	// Old preferences do not take part in the common download schedule.
	read.Automatic, read.Rules, read.DeferredUntil, read.PackagesFirstUnix = nil, nil, 0, 0
	s.f = read
	if err := s.historyMarker(); err != nil {
		s.loadErr = ErrState
	}
	return s
}

// save writes the state atomically, readable by root alone.
func (s *State) save() error {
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

// Prepare persists authorization without changing the installed version.
func (s *State) Prepare(id string, p Prepared) error {
	if id == "" || len(id) > 64 || !isletfile.ValidVersion(p.From) || !isletfile.ValidVersion(p.Version) || p.From == p.Version {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	if old, ok := s.f.Pending[id]; ok {
		a, b := old, p
		a.Transaction, b.Transaction = "", ""
		a.Started, b.Started = false, false
		a.Completed, b.Completed = false, false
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

// Plan records the offers, the first day each is seen, forgets the islets
// no longer offered, and decides. The policy decides first when it imposes
// the automatic downloads; else the person's choice; asked, a deferral
// stands until its day.
func (s *State) Plan(now time.Time, c policy.Computer, offers []Offer) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return Plan{}, s.loadErr
	}
	seen := map[string]Seen{}
	changed := false
	for _, o := range offers {
		if old, ok := s.f.Seen[o.Environment]; ok && old.Version == o.Version {
			seen[o.Environment] = old
			continue
		}
		seen[o.Environment] = Seen{Version: o.Version, FirstUnix: now.Unix()}
		changed = true
	}
	if len(seen) != len(s.f.Seen) {
		changed = true
	}
	if len(seen) == 0 {
		seen = nil
	}
	if changed {
		before, report, asked := s.f.Seen, s.f.DownloadAfter, s.f.DownloadNow
		if len(seen) == 0 || len(before) == 0 {
			s.f.DownloadAfter, s.f.DownloadNow = 0, false
		}
		s.f.Seen = seen
		if err := s.save(); err != nil {
			s.f.Seen, s.f.DownloadAfter, s.f.DownloadNow = before, report, asked
			return Plan{}, err
		}
	}
	return s.plan(now, c, seen), nil
}

// downloadNotice gives the person time to postpone a new batch.
const downloadNotice = time.Hour

func (s *State) plan(now time.Time, c policy.Computer, seen map[string]Seen) Plan {
	rules := c.Updates()
	plan := Plan{Rules: rules}
	var oldest time.Time
	for _, v := range seen {
		first := time.Unix(v.FirstUnix, 0)
		if oldest.IsZero() || first.Before(oldest) {
			oldest = first
		}
	}
	if oldest.IsZero() {
		return plan
	}
	deadline := oldest.Add(time.Duration(rules.MaxAge) * day)
	plan.Overdue = !now.Before(deadline)
	plan.Decision = Download
	if plan.Overdue || rules.DownloadDeferral == 0 || s.f.DownloadNow {
		return plan
	}
	noticeEnds := minTime(oldest.Add(downloadNotice), deadline)
	if s.f.DownloadAfter != 0 {
		// Lowering an administrative limit can shorten an existing report.
		until := minTime(time.Unix(s.f.DownloadAfter, 0), minTime(deadline, oldest.Add(downloadNotice+time.Duration(rules.DownloadDeferral)*day)))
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

// Current gives the decision for the offers kept, changing nothing.
func (s *State) Current(now time.Time, c policy.Computer) Plan {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plan(now, c, s.f.Seen)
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
	if !s.plan(now, c, s.f.Seen).Deferrable {
		return time.Time{}, ErrNotDeferrable
	}
	until := now.Add(time.Duration(c.Updates().DownloadDeferral) * day)
	before := s.f.DownloadAfter
	s.f.DownloadAfter = until.Unix()
	until = s.plan(now, c, s.f.Seen).DeferredUntil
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
	if s.plan(now, c, s.f.Seen).Decision == None || s.f.DownloadNow {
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
