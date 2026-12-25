package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/mdmreport"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/statecopy"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/strictjson"
)

// The state of Atoll across a change of version of the system, on our ISO
// (ARCHITECTURE.md 13.3, « État d’Atoll et retour arrière »). A version
// reads its files strictly, so refuses those a later one wrote with more in
// them, but for the configuration of the computer (computerSettingsFile).
// Before it writes anything, the first start of a version copies the
// files as the version before left them. Back to that one, by itself after
// a trial that failed or because the administrator asked for it, it takes from the
// copy the files it refuses, those alone, once.
//
// stateVersionFile names the version that last wrote the state: it alone
// tells a return. Nothing else, a file damaged least of all, ever takes the
// copy back.
const (
	stateVersionFile = "state-version"
	// stateBeforeDir is the copy, of the version before; stateLeftDir, what
	// a return put aside, for the later version to find its files again if
	// the return fails.
	stateBeforeDir = "state-before"
	stateLeftDir   = "state-left"
	// stateReturnedFile tells the last return that took files back, or left
	// settings of the computer out.
	stateReturnedFile = "state-returned.json"
	// stateUncopiedFile names the version whose trial stopped because the
	// state could not be copied, for the version before to try it again.
	stateUncopiedFile = "state-uncopied"
	// stateToldFor is how long the person is told it.
	stateToldFor = 7 * 24 * time.Hour
)

// stateReturn is this start of a version.
type stateReturn struct {
	dir     string
	version string
	// counted: systemd-boot counts this start, which it gives up, for the
	// other version, unless it is confirmed.
	counted bool
	// slot and commit are those running, for the record of a return.
	slot, commit string
	base         []string
	now          func() time.Time

	// from is the version left, asked a return the administrator asked for.
	from  string
	asked bool
	// bare are the people whose rules cannot come back.
	bare []string
}

// newStateReturn reads what runs; an error out of a deployment of our ISO.
func newStateReturn(dir string, base []string) (*stateReturn, error) {
	p, err := installedUpdatePolicy("/usr", nil)
	if err != nil {
		return nil, err
	}
	slot, err := runningSystemSlot()
	if err != nil {
		return nil, err
	}
	r := &stateReturn{dir: dir, version: p.currentVersion, slot: slot, base: base, now: time.Now}
	if link, err := os.Readlink(filepath.Join(systemDeploymentRoot, "ostree", "root."+slot)); err == nil {
		r.commit, _, _ = strings.Cut(filepath.Base(link), ".")
	}
	r.counted = startCounted()
	return r, nil
}

// startCounted tells whether systemd-boot counts this start, as the timer
// that gives it up does (osixia-atoll-boot-timeout.timer).
func startCounted() bool {
	found, err := filepath.Glob("/sys/firmware/efi/efivars/LoaderBootCountPath-*")
	return err == nil && len(found) != 0
}

func (r *stateReturn) path(name string) string { return filepath.Join(r.dir, name) }

// prepare readies the state for this version, before anything reads or
// writes it. An error refuses the start: only while systemd-boot counts it,
// the computer then going back by itself to the other version, its state as
// it was.
func (r *stateReturn) prepare() error {
	err := r.settle()
	if err != nil && !r.counted {
		// Refusing would leave the computer without Atoll. What was not done
		// is tried again at the next start.
		log.Printf("state: not made ready for version %s: %v", r.version, err)
		return nil
	}
	return err
}

func (r *stateReturn) settle() error {
	removeCheckDirs(r.dir)
	last, err := statecopy.ReadVersion(r.path(stateVersionFile))
	if err != nil {
		// None on a new computer. Not read, no return is told by it: this
		// version goes on with the files as they are.
		if !errors.Is(err, os.ErrNotExist) {
			if r.counted && !r.otherStopped() {
				// Perhaps a return: the other version, which wrote this state,
				// starts again and names itself. An update is not at fault.
				r.stopped()
				return fmt.Errorf("version that wrote the state not read: %w", err)
			}
			log.Printf("state: version that wrote it not read, no file taken back: %v", err)
		}
		return statecopy.WriteVersion(r.path(stateVersionFile), r.version)
	}
	// Back here by itself from a return asked that failed, or was cut while
	// it replaced the files.
	if left, err := statecopy.Read(r.path(stateLeftDir)); err == nil && left.From == r.version && (left.To == last || last == r.version) {
		if err := r.putBack(left); err != nil {
			// No other version to go back to: tried again at the next start.
			log.Printf("state: files put aside by the return to version %s not all found again: %v", left.To, err)
			return nil
		}
		log.Printf("state: files of version %s found again, the return to %s having failed", r.version, left.To)
		return nil
	}
	if last == r.version {
		if !r.counted {
			r.settled()
		}
		return nil
	}
	before, err := statecopy.Read(r.path(stateBeforeDir))
	if err == nil && before.From == r.version && before.To == last {
		r.from, r.asked = last, r.counted
		return r.takeBack(before)
	}
	// A return without its copy, whose files this version would read as they
	// are: with the vaults or the administration closed, perhaps.
	if r.counted && olderSystem(context.Background(), r.version, last) {
		return errStateNoCopy
	}
	return r.keep(last)
}

// otherStopped tells whether a return to an older version has just stopped
// for the same reason: this one, the version left, whose start systemd-boot
// counts too, would otherwise refuse as well and the computer restart without
// end. A note an update left before is of a version later than both.
func (r *stateReturn) otherStopped() bool {
	stopped, err := statecopy.ReadVersion(r.path(stateUncopiedFile))
	return err == nil && olderSystem(context.Background(), stopped, r.version)
}

// stopped notes that this trial stops because the state could not be copied.
// Not written, the version is left aside as any that failed.
func (r *stateReturn) stopped() {
	if err := statecopy.WriteVersion(r.path(stateUncopiedFile), r.version); err != nil {
		log.Printf("state: why version %s stops is not kept: %v", r.version, err)
	}
}

// keep copies the state as last left it, then lets this version write.
func (r *stateReturn) keep(last string) error {
	files, err := statecopy.Collect(r.dir, copiedState)
	if err == nil {
		err = statecopy.Write(r.path(stateBeforeDir), statecopy.Copy{From: last, To: r.version, Files: files})
	}
	if err != nil {
		auditSystemUpdate("state-copy", r.version, "failed")
		if r.counted {
			r.stopped()
			return fmt.Errorf("state of version %s not copied: %w", last, err)
		}
		// Confirmed already, or started by hand: refusing would leave the
		// computer without Atoll. A return may then lack files.
		log.Printf("state: files of version %s not copied, a return to it may not read them: %v", last, err)
		if err := statecopy.Remove(r.path(stateBeforeDir)); err != nil {
			return err
		}
	}
	if err := statecopy.Remove(r.path(stateLeftDir)); err != nil {
		return err
	}
	if err := statecopy.Replace(r.path(stateReturnedFile), nil); err != nil {
		return err
	}
	// Back to an older version without its copy, nothing is taken back, but
	// settings may be left out all the same.
	if data, err := statecopy.ReadFile(r.path(computerSettingsFile), statecopy.MaxFile); err == nil {
		if left := policystore.LeftOutOfComputer(data); len(left) != 0 && olderSystem(context.Background(), r.version, last) {
			if err := r.tell(last, []string{leftOutPart}); err != nil {
				return err
			}
		}
	}
	return statecopy.WriteVersion(r.path(stateVersionFile), r.version)
}

// tell keeps that this return, from the version from, lost parts.
func (r *stateReturn) tell(from string, parts []string) error {
	told, err := json.Marshal(stateReturned{Version: 1, From: from, To: r.version, AtUnix: max(r.now().Unix(), 1), Parts: parts})
	if err != nil {
		return err
	}
	if err := statecopy.Replace(r.path(stateReturnedFile), told); err != nil {
		return err
	}
	log.Printf("state-returned version=%s from=%s", r.version, from)
	return nil
}

// putBack gives this version its files again, those a return had replaced.
func (r *stateReturn) putBack(left statecopy.Copy) error {
	here, err := statecopy.Collect(r.dir, copiedState)
	if err != nil {
		return err
	}
	wholeMDM := false
	for name := range left.Files {
		wholeMDM = wholeMDM || strings.HasPrefix(name, mdmStateDir)
	}
	for name := range here {
		if _, ok := left.Files[name]; !ok && wholeMDM && strings.HasPrefix(name, mdmStateDir) {
			if err := statecopy.Replace(r.path(name), nil); err != nil {
				return err
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(left.Files)) {
		if err := statecopy.Replace(r.path(name), left.Files[name]); err != nil {
			return err
		}
	}
	if err := statecopy.Replace(r.path(stateReturnedFile), nil); err != nil {
		return err
	}
	if err := statecopy.WriteVersion(r.path(stateVersionFile), r.version); err != nil {
		return err
	}
	return statecopy.Remove(r.path(stateLeftDir))
}

// takeBack takes from before, the copy of this version, the files left by
// the later one that it refuses.
func (r *stateReturn) takeBack(before statecopy.Copy) error {
	now, err := statecopy.Collect(r.dir, copiedState)
	if err != nil {
		return err
	}
	// Cut halfway, the files already replaced are those put aside.
	if left, err := statecopy.Read(r.path(stateLeftDir)); err == nil && left.From == r.from && left.To == r.version {
		maps.DeleteFunc(now, func(name string, _ []byte) bool {
			return strings.HasPrefix(name, mdmStateDir) && slices.ContainsFunc(slices.Collect(maps.Keys(left.Files)), func(l string) bool { return strings.HasPrefix(l, mdmStateDir) })
		})
		maps.Copy(now, left.Files)
	}
	// What is never taken back must read, or this version would close the
	// vaults or the administration, or not start.
	if held, err := r.refusedHeld(); err != nil {
		return err
	} else if len(held) != 0 {
		log.Printf("state: files of version %s this version does not read, never taken back: %v", r.from, held)
		if r.asked {
			return errStateHeld
		}
	}
	change, parts, sure, err := r.replacements(before.Files, now)
	if err != nil {
		return err
	}
	if !sure {
		log.Printf("state: what was removed or revoked since version %s is not all known", r.from)
		if r.asked {
			// The later version still reads it: it goes on.
			return errStateUnsure
		}
	}
	_, replaced := change[computerSettingsFile]
	leftOut := !replaced && len(policystore.LeftOutOfComputer(now[computerSettingsFile])) != 0
	if len(change) != 0 || r.asked {
		aside := map[string][]byte{}
		for name := range change {
			if data, ok := now[name]; ok {
				aside[name] = data
			}
		}
		if leftOut {
			// Written again by this version, it would lose them for the later
			// one too, if the return fails.
			aside[computerSettingsFile] = now[computerSettingsFile]
		}
		if err := statecopy.Write(r.path(stateLeftDir), statecopy.Copy{From: r.from, To: r.version, Files: aside}); err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(change)) {
			if err := statecopy.Replace(r.path(name), change[name]); err != nil {
				return err
			}
		}
	}
	if len(parts) != 0 {
		log.Printf("state: taken back from the copy of version %s: %v", r.version, parts)
	}
	if leftOut {
		parts = append(parts, leftOutPart)
	}
	if len(parts) != 0 {
		if err := r.tell(r.from, parts); err != nil {
			return err
		}
	}
	if err := statecopy.WriteVersion(r.path(stateVersionFile), r.version); err != nil {
		return err
	}
	if !r.asked {
		r.settled()
	}
	return nil
}

var (
	errStateHeld   = errors.New("state: this version does not read the files that protect against an older state")
	errStateNoCopy = errors.New("state: no copy of this version to go back with")
	errStateUnsure = errors.New("state: what was removed or revoked since is not known")
)

// refusedHeld gives the files never taken back that this version refuses.
func (r *stateReturn) refusedHeld() ([]string, error) {
	files, err := statecopy.Collect(r.dir, func(name string) bool {
		f := stateFileOf(name)
		return f != nil && f.class == stateHeld
	})
	if err != nil {
		return nil, err
	}
	var refused []string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := r.reads(stateFileOf(name), map[string][]byte{name: files[name]}, name); err != nil {
			refused = append(refused, name)
		}
	}
	return refused, nil
}

// reads tells whether this version reads name among files, in a directory
// of their own: the readers write beside what they read.
func (r *stateReturn) reads(f *stateFile, files map[string][]byte, name string) error {
	dir, err := os.MkdirTemp(r.dir, ".state-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for name, data := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	if f.pattern == mdmStateDir {
		// Empty, it is no file of the copy.
		if err := os.MkdirAll(filepath.Join(dir, mdmStateDir, "people"), 0o700); err != nil {
			return err
		}
	}
	return f.check(r, dir, name)
}

// replacements are the files to change, nil to remove one, with the parts
// of the state they are of. sure: what was removed or revoked since is
// known, and stays so.
func (r *stateReturn) replacements(before, now map[string][]byte) (change map[string][]byte, parts []string, sure bool, err error) {
	change, sure = map[string][]byte{}, true
	touched := func(part string) {
		if !slices.Contains(parts, part) {
			parts = append(parts, part)
		}
	}
	mdm := func(files map[string][]byte) map[string][]byte {
		set := map[string][]byte{}
		for name, data := range files {
			if strings.HasPrefix(name, mdmStateDir) {
				set[name] = data
			}
		}
		return set
	}
	if set := mdm(now); len(set) != 0 && r.reads(stateFileOf(mdmStateDir+"x"), set, "") != nil {
		switch err := r.restoreMDM(mdm(before), set, change, &sure); {
		case err == nil:
			touched("mdm")
		case r.asked:
			return nil, nil, false, fmt.Errorf("MDM: %w", err)
		default:
			// Left as it is: its reader refuses to start rather than lift
			// what the MDM imposes.
			log.Printf("state: set of the MDM not taken back: %v", err)
		}
	}
	for _, f := range stateFiles {
		if f.class != stateCopied || f.pattern == mdmStateDir {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(now)) {
			if stateFileOf(name).pattern != f.pattern || r.reads(&f, map[string][]byte{name: now[name]}, name) == nil {
				continue
			}
			data, known := before[name], true
			var err error
			if f.restore != nil {
				data, known, err = f.restore(r, before[name], now[name])
			}
			if err == nil && data != nil {
				err = r.reads(&f, map[string][]byte{name: data}, name)
			}
			if err != nil {
				if r.asked {
					return nil, nil, false, fmt.Errorf("%s: %w", name, err)
				}
				log.Printf("state: %s not taken back: %v", name, err)
				continue
			}
			if person, ok := strings.CutPrefix(name, "policy/people/"); ok && data == nil {
				r.bare = append(r.bare, strings.TrimSuffix(person, ".json"))
			}
			change[name], sure = data, sure && known
			touched(f.part)
		}
	}
	if err := r.withhold(before, now, change, touched); err != nil {
		return nil, nil, false, err
	}
	return change, parts, sure, nil
}

// restoreMDM puts the set of the MDM to take back in change.
func (r *stateReturn) restoreMDM(before, now, change map[string][]byte, sure *bool) error {
	work, err := os.MkdirTemp(r.dir, ".state-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	inner := func(files map[string][]byte) map[string][]byte {
		out := map[string][]byte{}
		for name, data := range files {
			out[strings.TrimPrefix(name, mdmStateDir)] = data
		}
		return out
	}
	floors, err := statecopy.ReadFile(r.path(floorsPath), statecopy.MaxFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	set, err := policystore.RestoreMDM(work, inner(before), inner(now), floors)
	if err != nil {
		return err
	}
	for name := range now {
		change[name] = nil
	}
	for name, data := range set.Files {
		change[mdmStateDir+name] = data
	}
	if set.Floors != nil && !bytes.Equal(set.Floors, floors) {
		// Not undone with a return that fails: only a lower bound.
		if err := statecopy.Replace(r.path(floorsPath), set.Floors); err != nil {
			return err
		}
	}
	r.bare = append(r.bare, set.Bare...)
	*sure = *sure && set.Sure
	return nil
}

// withhold takes off the list the people added since whose rules this
// version refuses: she would otherwise be here without them.
func (r *stateReturn) withhold(before, now, change map[string][]byte, touched func(string)) error {
	const name = "persons.json"
	data, changed := change[name]
	if !changed {
		data = now[name]
	}
	var known, people personsFile
	if len(r.bare) == 0 || data == nil {
		return nil
	}
	if err := strictjson.Unmarshal(data, &people); err != nil {
		return err
	}
	if before[name] != nil {
		if err := strictjson.Unmarshal(before[name], &known); err != nil {
			return err
		}
	}
	kept := slices.DeleteFunc(slices.Clone(people.People), func(e *personEntry) bool {
		return slices.Contains(r.bare, e.ID) && !slices.ContainsFunc(known.People, func(k *personEntry) bool { return k.ID == e.ID })
	})
	if len(kept) == len(people.People) {
		return nil
	}
	if len(kept) == 0 {
		id, err := newPersonID()
		if err != nil {
			return err
		}
		kept = []*personEntry{{ID: id}}
	}
	people.People = kept
	data, err := json.Marshal(people)
	if err != nil {
		return err
	}
	change[name] = data
	touched("people")
	return nil
}

// settled forgets the copies once this version is confirmed: what a return
// put aside, and the copy a return came back to. That of the version before
// stays while the other slot holds it (forgetOther).
func (r *stateReturn) settled() {
	settleState(r.dir, r.version)
}

func settleState(dir, version string) {
	if err := statecopy.Remove(filepath.Join(dir, stateLeftDir)); err != nil {
		log.Printf("state: files put aside not removed: %v", err)
	}
	before := filepath.Join(dir, stateBeforeDir)
	if _, err := os.Lstat(before); err != nil {
		return
	}
	if c, err := statecopy.Read(before); err != nil || c.To != version {
		forgetState(dir)
	}
}

// forgetState removes the copy of the version before, which the computer
// cannot go back to any more.
func forgetState(dir string) {
	if err := statecopy.Remove(filepath.Join(dir, stateBeforeDir)); err != nil {
		log.Printf("state: copy of the version before not removed: %v", err)
	}
}

// copiedFor tells whether the copy to go back from version to to from is
// here: its names alone, read at each showing, or whole.
func copiedFor(dir, from, to string, whole bool) bool {
	read := statecopy.Versions
	if whole {
		read = func(path string) (string, string, error) {
			c, err := statecopy.Read(path)
			return c.From, c.To, err
		}
	}
	f, t, err := read(filepath.Join(dir, stateBeforeDir))
	return err == nil && f == from && t == to
}

// forgetOther removes the copy once the other slot no longer holds the
// version it is of.
func forgetOther(dir string, entries []os.DirEntry, slot string) {
	c, err := statecopy.Read(filepath.Join(dir, stateBeforeDir))
	if err != nil || slot == "" || len(entries) == 0 {
		return
	}
	other := bootBase(c.From, map[string]string{"a": "b", "b": "a"}[slot])
	for _, e := range entries {
		if name, ok := strings.CutPrefix(e.Name(), other); ok && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "+")) {
			return
		}
	}
	forgetState(dir)
}

// stateReturned is the last return that took files back, or left settings
// of the computer out (leftOutPart).
type stateReturned struct {
	Version int      `json:"version"`
	From    string   `json:"from"`
	To      string   `json:"to"`
	AtUnix  int64    `json:"atUnix"`
	Parts   []string `json:"parts"`
}

// readStateReturned reads it, once at the start; nil without one, or not
// read.
func readStateReturned(dir string) *stateReturned {
	data, err := statecopy.ReadFile(filepath.Join(dir, stateReturnedFile), 4<<10)
	if err != nil {
		return nil
	}
	var told stateReturned
	if strictjson.Unmarshal(data, &told) != nil || told.Version != 1 || told.AtUnix <= 0 {
		log.Printf("state: record of the last return not valid, left out")
		return nil
	}
	return &told
}

// report is the return, for the MDM.
func (s *stateReturned) report() *mdmreport.StateReturn {
	if s == nil {
		return nil
	}
	return &mdmreport.StateReturn{From: s.From, To: s.To, At: time.Unix(s.AtUnix, 0), Parts: s.Parts}
}

// withStateReturned tells the people for some days that changes were lost
// (ARCHITECTURE.md 10.7).
func withStateReturned(call func(context.Context, *agentv1.Request) *agentv1.Response, told *stateReturned, now func() time.Time) func(context.Context, *agentv1.Request) *agentv1.Response {
	if told == nil {
		return call
	}
	at := time.Unix(told.AtUnix, 0)
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if age := now().Sub(at); response != nil && r.Action != agentv1.Action_ACTION_DIAGNOSTICS && age < stateToldFor {
			response.Diagnostics = append(response.Diagnostics, &agentv1.DiagnosticComponent{Id: "state", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED})
		}
		return response
	}
}

// stateDirMu guards the cleanings against one another: the confirmation
// of the start and the preparation of an update may come together.
var stateDirMu sync.Mutex

func settleStateOf(dir, version string) {
	stateDirMu.Lock()
	defer stateDirMu.Unlock()
	settleState(dir, version)
}

// trialUncopied tells whether the last trial of version stopped only because
// the state could not be copied, and the state can be read whole now. The
// room is checked by the preparation.
func trialUncopied(dir, version string) bool {
	stopped, err := statecopy.ReadVersion(filepath.Join(dir, stateUncopiedFile))
	if err != nil || stopped != version {
		return false
	}
	_, err = statecopy.Collect(dir, copiedState)
	return err == nil
}

// forgetUncopied goes before each new trial, which may fail otherwise.
func forgetUncopied(dir string) error {
	return statecopy.Replace(filepath.Join(dir, stateUncopiedFile), nil)
}

func forgetStateOf(dir string) {
	stateDirMu.Lock()
	defer stateDirMu.Unlock()
	forgetState(dir)
}
