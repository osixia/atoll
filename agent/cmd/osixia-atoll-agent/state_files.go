package main

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/input"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/netcert"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/statecopy"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/strictjson"
)

// Every file osixia-atoll-agent keeps in its directory of state, and what
// becomes of it when the computer goes back to the version of Atoll before
// (state_return.go, ARCHITECTURE.md 13.3, « État d’Atoll et retour
// arrière »). A new file belongs here: a test refuses one left out.

type stateClass int

const (
	// stateCopied is copied before the first start of a new version, and
	// taken back alone when the version returned to refuses it.
	stateCopied stateClass = iota
	// stateHeld protects against an older state coming back, or holds the
	// key of a person: never copied, never taken back. Refused, a return
	// asked for does not take place.
	stateHeld
	// stateApart is neither: made again, or read by every version, or only
	// a comfort when it does not read.
	stateApart
)

// stateFile is one file, or several of a pattern (path.Match), or a whole
// directory (ending by /).
type stateFile struct {
	pattern string
	class   stateClass
	// part is its word for the journal and the MDM (stateCopied).
	part string
	// check tells whether this version reads it: name, in dir, a directory
	// for this alone, which holds no other file of the state.
	check func(r *stateReturn, dir, name string) error
	// restore gives what takes its place, from the file of the copy, nil
	// without one, and the file refused; sure, that what was removed or
	// revoked since was read. nil takes the copy as it is.
	restore func(r *stateReturn, before, left []byte) (data []byte, sure bool, err error)
}

// computerSettingsFile is the one file read with settings a later version
// added: they are left out, the rest stays (policystore.LeftOutOfComputer).
// leftOutPart tells it, beside the parts taken back.
const (
	computerSettingsFile = "policy/computer.json"
	leftOutPart          = "computer-left-out"
)

var stateFiles = []stateFile{
	// The policies first: a person whose rules cannot come back does not
	// either (stateReturn.withheld).
	{pattern: computerSettingsFile, part: "policies", check: checkPolicy},
	{pattern: "policy/organization.json", part: "policies", check: checkPolicy, restore: func(_ *stateReturn, before, left []byte) ([]byte, bool, error) {
		return policystore.RestoreOrganization(before, left)
	}},
	{pattern: "policy/own-choices.json", part: "policies", check: checkPolicy},
	{pattern: "policy/people/*.json", part: "policies", check: checkPolicy, restore: restorePersonPolicy},
	// Together, by its inventory (restoreMDM).
	{pattern: mdmStateDir, part: "mdm", check: checkPolicy},
	{pattern: "persons.json", part: "people", restore: restorePersons, check: func(_ *stateReturn, dir, name string) error {
		_, err := openPersonsWith(filepath.Join(dir, name), filepath.Join(dir, "ticket"), bootID, time.Now)
		return err
	}},
	{pattern: "environments.json", part: "islets", check: func(r *stateReturn, dir, name string) error {
		_, err := envlist.Open(filepath.Join(dir, name), r.base)
		return err
	}, restore: func(_ *stateReturn, before, left []byte) ([]byte, bool, error) {
		return envlist.Restore(before, left)
	}},
	{pattern: "admissions.json", part: "admissions", restore: restoreAdmissions, check: func(_ *stateReturn, dir, name string) error {
		_, err := openAdmissions(filepath.Join(dir, name), nil, nil, nil)
		return err
	}},
	{pattern: "import-commit.json", part: "imports", check: func(_ *stateReturn, dir, name string) error {
		return checkBytes(dir, name, func(data []byte) error { _, err := readTransferCommit(data); return err })
	}},
	{pattern: "islet-updates.json", part: "updates", check: func(_ *stateReturn, dir, name string) error {
		_, err := isletupdate.ReadBoot(filepath.Join(dir, name))
		return err
	}, restore: func(r *stateReturn, before, left []byte) ([]byte, bool, error) {
		var returned *isletupdate.Boot
		if r.asked {
			returned = isletupdate.ReturnedTo(r.now(), r.version, r.commit, r.slot, r.from)
		}
		return isletupdate.Restore(before, left, returned)
	}},
	{pattern: "vpns.pb", part: "networks", check: func(_ *stateReturn, dir, name string) error {
		_, err := vpn.Open(filepath.Join(dir, name), nil, nil)
		return err
	}},
	{pattern: "network.pb", part: "networks", check: func(_ *stateReturn, dir, name string) error {
		return netvm.CheckStore(filepath.Join(dir, name))
	}},
	{pattern: "holders.json", part: "settings", check: func(_ *stateReturn, dir, name string) error {
		_, err := holders.Confirmed(filepath.Join(dir, name))
		return err
	}},
	{pattern: "input.json", part: "settings", check: func(_ *stateReturn, dir, name string) error {
		return checkBytes(dir, name, input.Check)
	}},
	{pattern: enrollmentDir + "/enrollment.pb", part: "enrollment", check: func(_ *stateReturn, dir, name string) error {
		return checkBytes(dir, name, func(data []byte) error { _, err := enrollment.ReadState(data); return err })
	}},

	{pattern: "admin.json", class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		return admin.CheckState(filepath.Join(dir, name))
	}},
	{pattern: "tries.json", class: stateHeld, check: checkTries},
	{pattern: activationTriesFile, class: stateHeld, check: checkTries},
	{pattern: "vault-pins.json", class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		if openPins(filepath.Join(dir, name), nil).broken {
			return errStateUnread
		}
		return nil
	}},
	{pattern: "vault-keys.json", class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		if openKeys(filepath.Join(dir, name)).broken {
			return errStateUnread
		}
		return nil
	}},
	{pattern: "seal.key", class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		_, err := personaldir.OpenSealer(filepath.Join(dir, name), filepath.Join(dir, "none"))
		return err
	}},
	{pattern: "seals.json", class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		_, err := personaldir.OpenSealer(filepath.Join(dir, "none"), filepath.Join(dir, name))
		return err
	}},
	{pattern: "computer-vpn.key", class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		_, err := (&computerVPNKey{path: filepath.Join(dir, name)}).read()
		return err
	}},
	{pattern: "network-certificate.json", class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		return netcert.CheckFile(filepath.Join(dir, name))
	}},
	// Its number never goes back, and it keeps the way to the former MDM.
	{pattern: mdmExchangeName, class: stateHeld, check: func(_ *stateReturn, dir, name string) error {
		return checkBytes(dir, name, func(data []byte) error { _, err := readMDMExchange(data); return err })
	}},
	{pattern: floorsPath, class: stateHeld, check: checkPolicy},

	// Used once, or beside a file above.
	{pattern: "persons.json.next", class: stateApart},
	{pattern: "admin.json.next", class: stateApart},
	{pattern: "admin.json.initialized", class: stateApart},
	{pattern: "recovery-key.json", class: stateApart},
	{pattern: "islet-updates.json.initialized", class: stateApart},
	{pattern: "vault-open/", class: stateApart},
	// Fields it does not know are left out, or it starts again empty: a
	// device to accept again, a mark drawn anew, a journal sealed anew.
	{pattern: "bluetooth.pb", class: stateApart},
	{pattern: "retained.json", class: stateApart},
	{pattern: "displays.json", class: stateApart},
	{pattern: "computer-vpn-mark.json", class: stateApart},
	{pattern: secureJournalState, class: stateApart},
	{pattern: mdmJournalFile, class: stateApart},
	{pattern: "secure-journal-audit", class: stateApart},
	// Written by the installation alone (planned_source.go).
	{pattern: filepath.Base(installmedia.UpdateSourceFile), class: stateApart},
	{pattern: "dbx-written", class: stateApart},
	// An operation cut, given again by who asked it; large, or with a code:
	// never copied.
	{pattern: additionName, class: stateApart},
	{pattern: "imports/", class: stateApart},
	{pattern: "organization/", class: stateApart},
	// Named by their print, or signed by who publishes them.
	{pattern: "policy/files/", class: stateApart},
	{pattern: "system-update/", class: stateApart},
	{pattern: enrollmentDir + "/", class: stateApart},
	// Of the return itself.
	{pattern: stateVersionFile, class: stateApart},
	{pattern: stateReturnedFile, class: stateApart},
	{pattern: stateUncopiedFile, class: stateApart},
	{pattern: stateBeforeDir + "/", class: stateApart},
	{pattern: stateLeftDir + "/", class: stateApart},
}

const (
	mdmStateDir = "policy/mdm/"
	floorsPath  = "policy/" + policystore.FloorsFile
)

var errStateUnread = errors.New("file of the state not read by this version")

// stateFileOf is the line of stateFiles for name, a path in the directory
// of the state; nil for none.
func stateFileOf(name string) *stateFile {
	for i, f := range stateFiles {
		if dir, ok := strings.CutSuffix(f.pattern, "/"); ok && strings.HasPrefix(name, dir+"/") {
			return &stateFiles[i]
		}
		if ok, _ := path.Match(f.pattern, name); ok {
			return &stateFiles[i]
		}
	}
	return nil
}

func checkBytes(dir, name string, check func([]byte) error) error {
	data, err := statecopy.ReadFile(filepath.Join(dir, name), statecopy.MaxFile)
	if err != nil {
		return err
	}
	return check(data)
}

func checkPolicy(_ *stateReturn, dir, _ string) error {
	_, err := policystore.Open(filepath.Join(dir, "policy"))
	return err
}

func checkTries(_ *stateReturn, dir, name string) error {
	if openTries(filepath.Join(dir, name), nil).f.Penalty >= vaultFreeTries {
		// Refused, every person waits: so does a file that says it.
		return checkBytes(dir, name, func(data []byte) error {
			var f triesFile
			if strictjson.Unmarshal(data, &f) != nil || f.Version != triesVersion {
				return errStateUnread
			}
			return nil
		})
	}
	return nil
}

// restorePersonPolicy takes the rules of the copy; without, the person had
// none, or was not here (stateReturn.bare).
func restorePersonPolicy(r *stateReturn, before, _ []byte) ([]byte, bool, error) {
	return before, true, nil
}

// restorePersons keeps removed who was since, and gives no account number
// again. The people added since are not in the copy: they are no longer on
// the list, and nothing of theirs is erased.
func restorePersons(r *stateReturn, before, left []byte) ([]byte, bool, error) {
	var old, now personsFile
	if before == nil || strictjson.Unmarshal(before, &old) != nil || old.Version != personsVersion {
		return nil, false, errStateUnread
	}
	sure := json.Unmarshal(left, &now) == nil && now.Version == personsVersion && len(now.People) != 0
	if sure {
		here := map[string]*personEntry{}
		next := now.NextUID
		for _, e := range now.People {
			if e != nil {
				here[e.ID] = e
				if e.UID != 0 {
					next = max(next, e.UID+1)
				}
			}
		}
		if next > old.NextUID {
			old.NextUID = min(next, personUIDLast+1)
		}
		people := []*personEntry{}
		for _, e := range old.People {
			current := here[e.ID]
			if _, removed := now.Removed[e.ID]; removed || current == nil {
				continue
			}
			if current.Start != nil && current.Start.Welcomed {
				e.Start = &startChoice{Welcomed: true}
			}
			people = append(people, e)
		}
		old.People = people
		// What is left to clean of them, as the later version left it.
		old.Removed, old.RemovedAccounts, old.RemovedLinuxAccounts = now.Removed, now.RemovedAccounts, now.RemovedLinuxAccounts
		if old.FileRemoved == nil {
			old.FileRemoved = map[string]bool{}
		}
		maps.Copy(old.FileRemoved, now.FileRemoved)
	}
	if len(old.People) == 0 {
		// Everyone the copy knew was removed: a person without anything, as
		// on a new computer, whom the administrator code still lets in.
		id, err := newPersonID()
		if err != nil {
			return nil, false, err
		}
		old.People = []*personEntry{{ID: id}}
	}
	data, err := json.Marshal(old)
	return data, sure, err
}

// restoreAdmissions keeps who was let in and the codes that wait as they
// are now: the copy would give back a code used since.
func restoreAdmissions(_ *stateReturn, before, left []byte) ([]byte, bool, error) {
	var now admissionFile
	if json.Unmarshal(left, &now) == nil && now.Version == admissionVersion {
		now.Refused, now.WaitUntil = 0, 0
		data, err := json.Marshal(now)
		return data, true, err
	}
	// Not known: nobody of the copy is let in by a code of before.
	var old admissionFile
	if before == nil || strictjson.Unmarshal(before, &old) != nil {
		return nil, false, nil
	}
	for _, e := range old.People {
		if e != nil {
			e.Code = nil
		}
	}
	data, err := json.Marshal(old)
	return data, false, err
}

// copiedState tells the files a copy takes.
func copiedState(name string) bool {
	f := stateFileOf(name)
	return f != nil && f.class == stateCopied
}

func removeCheckDirs(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".state-") {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}
