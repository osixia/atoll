package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/mdmreport"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/statecopy"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

const (
	lucieID = "00000000000000a1"
	paulID  = "00000000000000b2"
	newID   = "00000000000000c3"
)

func returnOf(dir, version string, counted bool) *stateReturn {
	return &stateReturn{dir: dir, version: version, counted: counted, slot: "a", commit: strings.Repeat("a", 64), now: func() time.Time { return time.Unix(1790000000, 0) }}
}

func putState(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := statecopy.Replace(filepath.Join(dir, name), data); err != nil {
		t.Fatal(err)
	}
}

func stateOf(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// future is data with a field only a later version knows.
func future(data []byte) []byte {
	return bytes.Replace(data, []byte("{"), []byte(`{"later":1,`), 1)
}

func people(removed map[string]bool, next int, list ...*personEntry) personsFile {
	return personsFile{Version: personsVersion, People: list, Removed: removed, NextUID: next}
}

// updated is a computer of version 1.0 just updated to 2.0, which wrote.
func updated(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	putState(t, dir, "persons.json", marshal(t, people(nil, personUIDFirst+2, &personEntry{ID: lucieID, Name: "Lucie", UID: personUIDFirst}, &personEntry{ID: paulID, Name: "Paul", UID: personUIDFirst + 1})))
	putState(t, dir, "input.json", []byte(`{}`))
	putState(t, dir, "tries.json", marshal(t, triesFile{Version: triesVersion}))
	if err := returnOf(dir, "1.0", false).prepare(); err != nil {
		t.Fatal(err)
	}
	if err := returnOf(dir, "2.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	if c, err := statecopy.Read(filepath.Join(dir, stateBeforeDir)); err != nil || c.From != "1.0" || c.To != "2.0" || len(c.Files) != 2 {
		t.Fatalf("copy before the update: %v %v", c, err)
	}
	// Paul removed, someone added, each with an account of their own.
	later := people(map[string]bool{paulID: true}, personUIDFirst+3, &personEntry{ID: lucieID, Name: "Lucie M.", UID: personUIDFirst}, &personEntry{ID: newID, Name: "Zoé", UID: personUIDFirst + 2})
	putState(t, dir, "persons.json", future(marshal(t, later)))
	putState(t, dir, "input.json", []byte(`{ }`))
	return dir
}

func checkPeople(t *testing.T, dir string) {
	t.Helper()
	p, err := openPersonsWith(filepath.Join(dir, "persons.json"), filepath.Join(t.TempDir(), "ticket"), bootID, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.f.People) != 1 || p.f.People[0].ID != lucieID || !p.f.Removed[paulID] || p.f.Removed[newID] || p.f.NextUID != personUIDFirst+3 {
		t.Fatalf("people after the return: %+v", p.f)
	}
}

// The update failed its trial: the version before reads its people again,
// Paul still removed, keeps what it reads, and the copies are gone.
func TestStateReturnByItself(t *testing.T) {
	dir := updated(t)
	if err := returnOf(dir, "1.0", false).prepare(); err != nil {
		t.Fatal(err)
	}
	checkPeople(t, dir)
	if stateOf(t, dir, "input.json") != `{ }` {
		t.Fatal("a file it reads was taken back")
	}
	for _, gone := range []string{stateBeforeDir, stateLeftDir} {
		if _, err := os.Lstat(filepath.Join(dir, gone)); err == nil {
			t.Fatalf("%s left", gone)
		}
	}
	told := readStateReturned(dir)
	if told == nil || told.From != "2.0" || told.To != "1.0" || !slices.Equal(told.Parts, []string{"people"}) {
		t.Fatalf("%+v", told)
	}
	// Damaged after the return, it is not taken back a second time.
	putState(t, dir, "persons.json", []byte("torn"))
	if err := returnOf(dir, "1.0", false).prepare(); err != nil || stateOf(t, dir, "persons.json") != "torn" {
		t.Fatal("taken back twice", err)
	}
}

// Nothing refused: nothing changes, and nobody is told of a loss.
func TestStateReturnNothingLost(t *testing.T) {
	dir := updated(t)
	putState(t, dir, "persons.json", marshal(t, people(nil, 0, &personEntry{ID: newID})))
	if err := returnOf(dir, "1.0", false).prepare(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stateOf(t, dir, "persons.json"), newID) || readStateReturned(dir) != nil {
		t.Fatal("a file read was taken back")
	}
}

// A file damaged, or falsified, without a return never brings the copy.
func TestStateDamagedNoReturn(t *testing.T) {
	dir := updated(t)
	for _, counted := range []bool{true, false} {
		putState(t, dir, "persons.json", []byte("torn"))
		if err := returnOf(dir, "2.0", counted).prepare(); err != nil || stateOf(t, dir, "persons.json") != "torn" {
			t.Fatal("a damaged file taken back", err)
		}
	}
	// Nor does the version of the state, not read or gone.
	for _, mark := range [][]byte{[]byte("torn"), nil} {
		dir := updated(t)
		putState(t, dir, stateVersionFile, mark)
		later := stateOf(t, dir, "persons.json")
		if err := returnOf(dir, "1.0", false).prepare(); err != nil || stateOf(t, dir, "persons.json") != later {
			t.Fatal("taken back without knowing of a return", err)
		}
	}
	// Nor a third version.
	dir = updated(t)
	if err := returnOf(dir, "0.9", false).prepare(); err != nil || !strings.Contains(stateOf(t, dir, "persons.json"), "later") {
		t.Fatal("the copy of another version taken", err)
	}
}

// A return a person asked for, tried: what is put aside comes back if it
// fails, and goes once it is confirmed.
func TestStateReturnAsked(t *testing.T) {
	dir := updated(t)
	settleState(dir, "2.0")
	later := stateOf(t, dir, "persons.json")
	if err := returnOf(dir, "1.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	checkPeople(t, dir)
	if err := returnOf(dir, "2.0", false).prepare(); err != nil {
		t.Fatal(err)
	}
	if stateOf(t, dir, "persons.json") != later || readStateReturned(dir) != nil {
		t.Fatal("the version returned from did not find its files again")
	}
	if _, err := os.Lstat(filepath.Join(dir, stateLeftDir)); err == nil {
		t.Fatal("files put aside left")
	}
	// Asked again, this time confirmed.
	if err := returnOf(dir, "1.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	checkPeople(t, dir)
	settleState(dir, "1.0")
	for _, gone := range []string{stateBeforeDir, stateLeftDir} {
		if _, err := os.Lstat(filepath.Join(dir, gone)); err == nil {
			t.Fatalf("%s left", gone)
		}
	}
	if readStateReturned(dir) == nil {
		t.Fatal("the return is no longer told")
	}
}

// Cut while the files are replaced, the return is finished by the version
// returned to, or undone by the other.
func TestStateReturnCut(t *testing.T) {
	for name, finish := range map[string]bool{"finished": true, "undone": false} {
		dir := updated(t)
		later := stateOf(t, dir, "persons.json")
		if err := returnOf(dir, "1.0", true).prepare(); err != nil {
			t.Fatal(err)
		}
		// As a cut just before the last write leaves it.
		putState(t, dir, stateVersionFile, []byte("2.0\n"))
		if finish {
			if err := returnOf(dir, "1.0", true).prepare(); err != nil {
				t.Fatal(name, err)
			}
			checkPeople(t, dir)
			if told := readStateReturned(dir); told == nil || !slices.Equal(told.Parts, []string{"people"}) {
				t.Fatal(name, told)
			}
			later := later
			if err := returnOf(dir, "2.0", false).prepare(); err != nil || stateOf(t, dir, "persons.json") != later {
				t.Fatal(name, "what was put aside was lost by the second start", err)
			}
		} else if err := returnOf(dir, "2.0", false).prepare(); err != nil || stateOf(t, dir, "persons.json") != later {
			t.Fatal(name, err)
		}
	}
}

// What protects against an older state is never copied; refused, a return
// asked for does not take place, and nothing changed.
func TestStateReturnHeldRefused(t *testing.T) {
	for name, data := range map[string][]byte{
		"tries.json":        future(marshal(t, triesFile{Version: triesVersion})),
		activationTriesFile: []byte("torn"),
		"vault-pins.json":   []byte("torn"),
		"vault-keys.json":   []byte("torn"),
		"admin.json":        []byte(`{"later":1}`),
		"seals.json":        []byte("torn"),
		"seal.key":          []byte("short"),
		"computer-vpn.key":  []byte("torn"),
		floorsPath:          []byte("torn"),
	} {
		if copiedState(name) {
			t.Errorf("%s copied", name)
		}
		dir := updated(t)
		later := stateOf(t, dir, "persons.json")
		putState(t, dir, name, data)
		if err := returnOf(dir, "1.0", true).prepare(); err == nil {
			t.Errorf("%s refused, the return goes on", name)
		}
		if stateOf(t, dir, "persons.json") != later || stateOf(t, dir, stateVersionFile) != "2.0\n" || stateOf(t, dir, name) != string(data) {
			t.Errorf("%s: changed by a return that did not take place", name)
		}
		// By itself, there is no other version left: the people come back,
		// that file stays refused.
		if err := returnOf(dir, "1.0", false).prepare(); err != nil || stateOf(t, dir, name) != string(data) {
			t.Errorf("%s: %v", name, err)
		}
		checkPeople(t, dir)
	}
}

// Without its copy, or the version that wrote the state not known, a return
// asked for does not take place and nothing changes; an update still does.
func TestStateReturnWithoutCopy(t *testing.T) {
	for name, spoil := range map[string]func(dir string){
		"gone": func(dir string) { forgetState(dir) },
		"torn": func(dir string) { putState(t, dir, stateBeforeDir+"/files/input.json", []byte("torn")) },
		"other": func(dir string) {
			_ = statecopy.Write(filepath.Join(dir, stateBeforeDir), statecopy.Copy{From: "0.9", To: "2.0"})
		},
		"version not read": func(dir string) { putState(t, dir, stateVersionFile, []byte("torn")) },
	} {
		dir := updated(t)
		if !copiedFor(dir, "1.0", "2.0", true) || !copiedFor(dir, "1.0", "2.0", false) || copiedFor(dir, "1.0", "3.0", false) {
			t.Fatal("copy of the return not told")
		}
		spoil(dir)
		if name != "version not read" && copiedFor(dir, "1.0", "2.0", true) {
			t.Errorf("%s: return offered", name)
		}
		later, version := stateOf(t, dir, "persons.json"), stateOf(t, dir, stateVersionFile)
		if err := returnOf(dir, "1.0", true).prepare(); err == nil {
			t.Errorf("%s: the return goes on", name)
		}
		if stateOf(t, dir, "persons.json") != later || stateOf(t, dir, stateVersionFile) != version {
			t.Errorf("%s: changed by a return that did not take place", name)
		}
		if err := returnOf(dir, "2.0", false).prepare(); err != nil || stateOf(t, dir, stateVersionFile) != "2.0\n" {
			t.Errorf("%s: the later version does not go on: %v", name, err)
		}
		if err := returnOf(dir, "3.0", true).prepare(); err != nil {
			t.Errorf("%s: the next version refused: %v", name, err)
		}
	}
}

// Back from a return given up, the version left is counted too: it goes on,
// or the computer would restart from one to the other without end.
func TestStateReturnGivenUpEnds(t *testing.T) {
	dir := updated(t)
	putState(t, dir, stateVersionFile, []byte("torn"))
	later := stateOf(t, dir, "persons.json")
	// Left by an update that stopped before the return was asked for.
	putState(t, dir, stateUncopiedFile, []byte("3.0\n"))
	if err := returnOf(dir, "1.0", true).prepare(); err == nil {
		t.Fatal("the return goes on")
	}
	if err := returnOf(dir, "2.0", true).prepare(); err != nil || stateOf(t, dir, stateVersionFile) != "2.0\n" || stateOf(t, dir, "persons.json") != later {
		t.Fatal("the version left does not go on: ", err)
	}
	// The next return is judged anew.
	putState(t, dir, stateVersionFile, []byte("torn"))
	if err := returnOf(dir, "1.0", true).prepare(); err == nil {
		t.Fatal("the next return goes on")
	}
}

// Who was removed since cannot be known: a return asked for is given up.
func TestStateReturnUnsure(t *testing.T) {
	dir := updated(t)
	putState(t, dir, "persons.json", []byte("torn"))
	if err := returnOf(dir, "1.0", true).prepare(); err == nil || stateOf(t, dir, "persons.json") != "torn" {
		t.Fatal("a return that may bring back who was removed", err)
	}
	if err := returnOf(dir, "1.0", false).prepare(); err != nil || !strings.Contains(stateOf(t, dir, "persons.json"), lucieID) {
		t.Fatal(err)
	}
}

// Without a copy, an update tried is given up before it writes; one no
// longer counted goes on.
func TestStateCopyImpossible(t *testing.T) {
	for _, counted := range []bool{true, false} {
		dir := t.TempDir()
		putState(t, dir, stateVersionFile, []byte("1.0\n"))
		if err := statecopy.Write(filepath.Join(dir, stateBeforeDir), statecopy.Copy{From: "0.9", To: "1.0"}); err != nil {
			t.Fatal(err)
		}
		putState(t, dir, "persons.json", []byte("x"))
		if err := os.Truncate(filepath.Join(dir, "persons.json"), statecopy.MaxFile+1); err != nil {
			t.Fatal(err)
		}
		err := returnOf(dir, "2.0", counted).prepare()
		if counted != (err != nil) {
			t.Fatal(counted, err)
		}
		if want := map[bool]string{true: "1.0\n", false: "2.0\n"}[counted]; stateOf(t, dir, stateVersionFile) != want {
			t.Fatal(counted, stateOf(t, dir, stateVersionFile))
		}
		// The copy of a version no longer here does not stay.
		if _, err := os.Lstat(filepath.Join(dir, stateBeforeDir)); !counted && err == nil {
			t.Fatal("stale copy left")
		}
	}
}

// A second update takes the place of the first; the copy goes with the
// version it is of.
func TestStateCopyLife(t *testing.T) {
	dir := updated(t)
	settleState(dir, "2.0")
	base := bootBase("1.0", "b")
	entries, err := os.ReadDir(bootFiles(t, base+".efi", bootBase("2.0", "a")+".efi"))
	if err != nil {
		t.Fatal(err)
	}
	forgetOther(dir, entries, "a")
	if _, err := statecopy.Read(filepath.Join(dir, stateBeforeDir)); err != nil {
		t.Fatal("copy gone while the version before is there", err)
	}
	if err := returnOf(dir, "3.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	if c, err := statecopy.Read(filepath.Join(dir, stateBeforeDir)); err != nil || c.From != "2.0" || c.To != "3.0" || !bytes.Contains(c.Files["persons.json"], []byte("later")) {
		t.Fatal(c.From, c.To, err)
	}
	forgetOther(dir, entries, "b")
	if _, err := statecopy.Read(filepath.Join(dir, stateBeforeDir)); err != nil {
		t.Fatal("copy of the other slot removed", err)
	}
	forgetOther(dir, entries, "a")
	if _, err := os.Lstat(filepath.Join(dir, stateBeforeDir)); err == nil {
		t.Fatal("copy of a version no longer there")
	}
}

// Every other file of the copy, refused, comes back as it was.
func TestStateReturnOtherFiles(t *testing.T) {
	islet := func(id string, index int) envlist.Entry {
		return envlist.Entry{ID: id, Index: index, Islet: true, Publisher: "osixia", PublisherIslet: "debian", Instance: id, Person: lucieID, Version: "1"}
	}
	list := func(entries ...envlist.Entry) []byte {
		return marshal(t, map[string]any{"version": 1, "entries": entries})
	}
	dir := t.TempDir()
	putState(t, dir, "persons.json", marshal(t, people(nil, 0, &personEntry{ID: lucieID})))
	putState(t, dir, "environments.json", list(islet("islet-aaaaaaaa", 0), islet("islet-bbbbbbbb", 1)))
	putState(t, dir, "admissions.json", marshal(t, admissionFile{Version: admissionVersion, People: map[string]*admissionEntry{lucieID: {Code: bytes.Repeat([]byte{1}, 32)}}}))
	putState(t, dir, "policy/computer.json", marshal(t, policy.Computer{}))
	for _, name := range []string{"environments.json", "admissions.json", "policy/computer.json"} {
		if err := returnOf(dir, "1.0", false).reads(stateFileOf(name), map[string][]byte{name: []byte(stateOf(t, dir, name))}, name); err != nil {
			t.Fatal(name, err)
		}
	}
	for _, r := range []*stateReturn{returnOf(dir, "1.0", false), returnOf(dir, "2.0", true)} {
		if err := r.prepare(); err != nil {
			t.Fatal(err)
		}
	}
	putState(t, dir, "environments.json", future(list(islet("islet-aaaaaaaa", 0))))
	putState(t, dir, "admissions.json", future(marshal(t, admissionFile{Version: admissionVersion, People: map[string]*admissionEntry{lucieID: {Admitted: true}}})))
	putState(t, dir, "policy/computer.json", []byte(`{"export":{"value":true,"later":1}}`))
	putState(t, dir, "network.pb", []byte("\xff\xff"))
	putState(t, dir, "holders.json", []byte("torn"))
	putState(t, dir, "input.json", []byte("torn"))
	putState(t, dir, "enrollment/enrollment.pb", []byte("\xff\xff"))
	if err := returnOf(dir, "1.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	if got := stateOf(t, dir, "environments.json"); !strings.Contains(got, "islet-aaaaaaaa") || strings.Contains(got, "islet-bbbbbbbb") {
		t.Fatal("an islet removed since came back", got)
	}
	// The code was used since: it does not let in again.
	if got := stateOf(t, dir, "admissions.json"); !strings.Contains(got, "admitted") || strings.Contains(got, "code") {
		t.Fatal(got)
	}
	if _, err := policystore.Open(filepath.Join(dir, "policy")); err != nil {
		t.Fatal(err)
	}
	// Without a file before, none after.
	for _, name := range []string{"network.pb", "holders.json", "input.json", "enrollment/enrollment.pb"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s left refused", name)
		}
	}
	if told := readStateReturned(dir); told == nil || !slices.Equal(told.Parts, []string{"policies", "islets", "admissions", "networks", "settings", "enrollment"}) {
		t.Fatalf("%+v", told)
	}
}

// The record of the update tried would not name the return under way: the
// one put back does, for the start to be confirmed.
func TestStateReturnUpdateRecord(t *testing.T) {
	dir := updated(t)
	putState(t, dir, "persons.json", marshal(t, people(nil, 0, &personEntry{ID: lucieID})))
	putState(t, dir, "islet-updates.json", []byte(`{"version":1}`))
	if err := returnOf(dir, "3.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	putState(t, dir, "islet-updates.json", []byte(`{"version":1,"later":1}`))
	if err := returnOf(dir, "2.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	b, err := isletupdate.ReadBoot(filepath.Join(dir, "islet-updates.json"))
	if err != nil || b.Version != "2.0" || b.From != "3.0" || b.Slot != "a" {
		t.Fatalf("%+v %v", b, err)
	}
}

// Someone added since whose rules cannot come back does not stay without.
func TestStateReturnWithoutRules(t *testing.T) {
	dir := updated(t)
	putState(t, dir, "persons.json", marshal(t, people(nil, 0, &personEntry{ID: lucieID}, &personEntry{ID: newID})))
	putState(t, dir, "policy/people/"+newID+".json", []byte(`{"later":1}`))
	putState(t, dir, "policy/people/"+lucieID+".json", []byte(`{"later":1}`))
	if err := returnOf(dir, "1.0", false).prepare(); err != nil {
		t.Fatal(err)
	}
	if got := stateOf(t, dir, "persons.json"); strings.Contains(got, newID) || !strings.Contains(got, lucieID) {
		t.Fatal(got)
	}
}

// The set of the MDM returns whole, its revision a floor.
func TestStateReturnMDM(t *testing.T) {
	dir := updated(t)
	putState(t, dir, "persons.json", marshal(t, people(nil, 0, &personEntry{ID: lucieID})))
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	installPersonMDM(t, store, lucieID)
	if err := returnOf(dir, "3.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	file := "policy/mdm/people/" + lucieID + ".json"
	kept := stateOf(t, dir, file)
	var envelope map[string][]byte
	if err := json.Unmarshal([]byte(kept), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["payload"] = bytes.Replace(bytes.Replace(envelope["payload"], []byte(`"revision":1`), []byte(`"revision":4`), 1), []byte(`"document":{`), []byte(`"document":{"later":1,`), 1)
	changed := marshal(t, envelope)
	putState(t, dir, file, changed)
	if err := returnOf(dir, "2.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	if stateOf(t, dir, file) != kept || !strings.Contains(stateOf(t, dir, floorsPath), `"revision":4`) {
		t.Fatal("document of the MDM not taken back, or its revision forgotten")
	}
	if store, err = policystore.Open(filepath.Join(dir, "policy")); err != nil || store.MDMRevision(policy.MDMPerson, lucieID) != 1 {
		t.Fatal(err)
	}
	// The return undone gives the later one again.
	if err := returnOf(dir, "3.0", false).prepare(); err != nil || stateOf(t, dir, file) != string(changed) {
		t.Fatal(err)
	}
}

// Settings of the computer the later version added are left out by the one
// returned to, the rest staying as changed since, and it is told; the later
// version finds them again if the return fails.
func TestStateReturnComputerLeftOut(t *testing.T) {
	const file = computerSettingsFile
	later := future(marshal(t, policy.Computer{Export: &policy.Setting[bool]{Value: false, Imposed: true}}))
	check := func(t *testing.T, dir string, parts ...string) {
		t.Helper()
		if stateOf(t, dir, file) != string(later) {
			t.Fatal("settings changed since taken back", stateOf(t, dir, file))
		}
		s, err := policystore.Open(filepath.Join(dir, "policy"))
		if err != nil || s.Computer().Export == nil || !s.Computer().Export.Imposed {
			t.Fatal("the others not kept", err)
		}
		if told := readStateReturned(dir); told == nil && len(parts) != 0 || told != nil && !slices.Equal(told.Parts, parts) {
			t.Fatalf("told %+v, want %v", told, parts)
		}
	}
	t.Run("by itself", func(t *testing.T) {
		dir := updated(t)
		putState(t, dir, file, later)
		if err := returnOf(dir, "1.0", false).prepare(); err != nil {
			t.Fatal(err)
		}
		check(t, dir, "people", leftOutPart)
	})
	t.Run("without a copy", func(t *testing.T) {
		dir := updated(t)
		putState(t, dir, file, later)
		forgetState(dir)
		if err := returnOf(dir, "1.0", false).prepare(); err != nil {
			t.Fatal(err)
		}
		check(t, dir, leftOutPart)
	})
	t.Run("asked, then failed", func(t *testing.T) {
		dir := updated(t)
		putState(t, dir, file, later)
		if err := returnOf(dir, "1.0", true).prepare(); err != nil {
			t.Fatal(err)
		}
		check(t, dir, "people", leftOutPart)
		// Written again, without what this version does not know.
		putState(t, dir, file, marshal(t, policy.Computer{}))
		if err := returnOf(dir, "2.0", false).prepare(); err != nil {
			t.Fatal(err)
		}
		check(t, dir)
	})
	t.Run("an update", func(t *testing.T) {
		dir := updated(t)
		putState(t, dir, file, later)
		if err := returnOf(dir, "3.0", false).prepare(); err != nil {
			t.Fatal(err)
		}
		check(t, dir)
	})
	if n := len(mdmreport.State(mdmreport.Inputs{StateReturn: &mdmreport.StateReturn{Parts: []string{leftOutPart}}}).StateReturn.Parts); n != 1 {
		t.Fatal("not told to the MDM")
	}
}

func TestStateReturnTold(t *testing.T) {
	now := time.Unix(1790000000, 0)
	told := &stateReturned{From: "2.0", To: "1.0", AtUnix: now.Unix(), Parts: []string{"people"}}
	call := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	for age, want := range map[time.Duration]int{0: 1, 8 * 24 * time.Hour: 0} {
		got := withStateReturned(call, told, func() time.Time { return now.Add(age) })(context.Background(), &agentv1.Request{})
		if len(got.Diagnostics) != want || want == 1 && got.Diagnostics[0].Id != "state" {
			t.Fatal(age, got)
		}
	}
	if s := (mdmStateSources{returned: told}).returned.report(); s.From != "2.0" || s.To != "1.0" || !s.At.Equal(now) || (*stateReturned)(nil).report() != nil {
		t.Fatal(s)
	}
	for _, f := range stateFiles {
		if f.class == stateCopied && (f.part == "" || f.check == nil) || f.class == stateHeld && f.check == nil {
			t.Errorf("%s: without part or check", f.pattern)
		}
		if f.class == stateCopied && len(mdmreport.State(mdmreport.Inputs{StateReturn: &mdmreport.StateReturn{Parts: []string{f.part}}}).StateReturn.Parts) != 1 {
			t.Errorf("%s: part %q not told to the MDM", f.pattern, f.part)
		}
	}
}

// elsewhere are the names of files kept in the vault of a person, in an
// image, or in a directory classed whole, never alone in that of the state:
// a return leaves them as they are (ARCHITECTURE.md 13.3).
var elsewhere = []string{
	// Of organization/.
	"activation-codes.json", "people-preparing.json",
	// Of imports/.
	"activation.json",
	// Of policy/mdm/.
	"anchor.json",
	// Of the image of an islet.
	"catalog.json", "frozen.json",
	// Of an export under way.
	"job.json",
	// Of a copy itself.
	"manifest.json",
	// Of the vault of a person.
	"archipelagos.pb", "assistance.pb", "catalog-tokens.json", "catalogs.json", "clipboard-sending.pb", "device-access.pb", "device-rules.pb", "energy.pb", "file-sending.pb", "given-catalog-tokens.json", "lends.json", "lock-delays.pb", "network-state.pb", "portable-islets.json", "portable-state.json", "preferences.json", "version-change.json", "wifi.pb",
}

// Every file the sources of osixia-atoll-agent name is classed: a new one
// says whether a return copies it, holds it or leaves it.
func TestStateFilesClassed(t *testing.T) {
	named := regexp.MustCompile(`"([a-z0-9][a-z0-9-]*\.(?:json|pb|key))"`)
	found := map[string]string{}
	for _, root := range []string{".", "../../internal", "../../../contracts/personprefs"} {
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "state_files.go" {
				return err
			}
			data, err := os.ReadFile(path)
			for _, m := range named.FindAllSubmatch(data, -1) {
				found[string(m[1])] = path
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	classed := func(name string) bool {
		return slices.Contains(elsewhere, name) || slices.ContainsFunc(stateFiles, func(f stateFile) bool { return filepath.Base(f.pattern) == name })
	}
	for _, name := range slices.Sorted(maps.Keys(found)) {
		if !classed(name) {
			t.Errorf("%s (%s): say in stateFiles what a return to the version before does with it, or in elsewhere that it is elsewhere", name, found[name])
		}
	}
	for _, name := range elsewhere {
		if found[name] == "" {
			t.Errorf("%s: no longer named", name)
		}
	}
}
