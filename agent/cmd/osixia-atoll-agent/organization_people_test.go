package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
)

// As many people as a computer keeps, given by an organization file without
// an MDM (ARCHITECTURE.md 6.0): they take the place of the unnamed person,
// or of those of the file before, in one write.

// filledComputer is a new computer of our ISO that an organization file
// fills, everything opened again from dir by start.
type filledComputer struct {
	t         *testing.T
	dir, kept string
	key       *orgcatest.Org
	at        time.Time
	tr        *policyTransfer
	// ctx is that of the file used.
	ctx   context.Context
	store *policystore.Store
	// published is told each account given; nil for nothing.
	published func()
}

func newFilledComputer(t *testing.T) *filledComputer {
	t.Helper()
	c := &filledComputer{t: t, dir: t.TempDir(), key: orgcatest.New(), at: time.Now().Add(-time.Hour)}
	c.kept = keptOrganizationDir(c.dir)
	if err := os.MkdirAll(c.kept, 0o700); err != nil {
		t.Fatal(err)
	}
	c.start()
	return c
}

// start opens everything again from the disk, as osixia-atoll-agent does
// before it comes to the people of the file.
func (c *filledComputer) start() {
	c.t.Helper()
	c.published, c.ctx = nil, c.t.Context()
	store, err := policystore.Open(filepath.Join(c.dir, "policy"))
	if err != nil {
		c.t.Fatal(err)
	}
	people, err := openPersons(filepath.Join(c.dir, "persons.json"))
	if err != nil {
		c.t.Fatal(err)
	}
	if err := people.GiveAccounts(func(string, int) {
		if c.published != nil {
			c.published()
		}
	}); err != nil {
		c.t.Fatal(err)
	}
	pending, err := openPendingImports(filepath.Join(c.dir, "imports"), os.Getuid(), nil)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := pending.ReconcilePeople(people.Known); err != nil {
		c.t.Fatal(err)
	}
	admitted, err := openAdmissions(filepath.Join(c.dir, "admissions.json"), people.Current, func() bool { return true }, func(string) error { return errAdmissionWrong })
	if err != nil {
		c.t.Fatal(err)
	}
	c.store = store
	c.tr = &policyTransfer{store: store, people: people, iso: true, person: people.Current, now: time.Now, pending: pending, admitted: admitted, journal: filepath.Join(c.dir, "import-commit.json")}
}

// filePeople are n people named prefix, each with a policy; the first and
// the last with data waiting, whose sealing is slow.
func filePeople(prefix string, n int) []policybundle.Person {
	var people []policybundle.Person
	for i := range n {
		p := policybundle.Person{Key: fmt.Sprintf("%s%d", strings.ToLower(prefix), i), Name: fmt.Sprintf("%s %d", prefix, i),
			Policy: policy.Policy{ScreenReader: &policy.Setting[bool]{Value: true}}}
		if i == 0 || i == n-1 {
			p.Catalogs = &catalogtrust.File{Version: catalogtrust.Version}
		}
		people = append(people, p)
	}
	return people
}

// file is a file that gives people, newer than the one before.
func (c *filledComputer) file(people ...policybundle.Person) []byte {
	c.t.Helper()
	c.at = c.at.Add(time.Minute)
	var print []byte
	if len(people) != 0 {
		print = writePeopleExport(c.t, c.kept, people...)
	}
	return signedFile(c.t, c.key, print, c.at)
}

func (c *filledComputer) use(raw []byte) error {
	return useOrganizationFile(c.ctx, c.kept, raw, nil, nil, c.tr, c.tr.people.New(), time.Now())
}

func (c *filledComputer) names() []string {
	var names []string
	for _, p := range c.tr.people.List() {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return names
}

func namesOf(people []policybundle.Person) []string {
	var names []string
	for _, p := range people {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return names
}

// resume ends, after a start, what a cut stopped.
func (c *filledComputer) resume() {
	c.t.Helper()
	if _, err := applyKeptPeople(c.t.Context(), c.kept, c.tr, time.Now()); err != nil {
		c.t.Fatal(err)
	}
	if err := openKeptPeople(c.kept, c.tr); err != nil {
		c.t.Fatal(err)
	}
}

// whole checks that the computer has the people named names and, on the
// disk, nothing of anyone else: no policy, admission, data nor code; an
// account each, and those removed waiting for their cleaning.
func (c *filledComputer) whole(when string, names []string) {
	c.t.Helper()
	if !reflect.DeepEqual(c.names(), names) || !c.tr.people.New() {
		c.t.Fatalf("%s: people %v", when, c.names())
	}
	uids, ids := map[int]bool{}, map[string]bool{}
	for _, e := range c.tr.people.f.People {
		if e.UID == 0 || uids[e.UID] {
			c.t.Fatalf("%s: account %d of %s", when, e.UID, e.Name)
		}
		uids[e.UID], ids[e.ID] = true, true
	}
	for id := range c.tr.people.f.Removed {
		if c.tr.people.removedAccount(id) == 0 {
			c.t.Fatalf("%s: account of a person removed forgotten", when)
		}
	}
	// Those removed are cleaned after (personDeletion.Resume).
	for _, id := range c.tr.people.pendingRemovals() {
		if err := errors.Join(c.tr.admitted.Forget(id), c.tr.pending.Erase(c.t.Context(), id), c.store.Remove(id)); err != nil {
			c.t.Fatal(err)
		}
	}
	if err := openKeptPeople(c.kept, c.tr); err != nil {
		c.t.Fatal(err)
	}
	stranger := func(kind, id string) {
		if !ids[id] {
			c.t.Fatalf("%s: %s left of someone not here: %s", when, kind, id)
		}
	}
	for _, dir := range []string{filepath.Join(c.dir, "policy", "people"), filepath.Join(c.dir, "imports")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			c.t.Fatal(err)
		}
		for _, e := range entries {
			stranger(filepath.Base(dir), strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	for id := range c.tr.admitted.f.People {
		stranger("admission", id)
	}
	codes, err := (keptCodes{path: filepath.Join(c.kept, keptCodesName)}).read()
	if err != nil {
		c.t.Fatal(err)
	}
	for id := range codes {
		stranger("code", id)
	}
	if _, err := os.Lstat(filepath.Join(c.kept, preparedName)); !errors.Is(err, os.ErrNotExist) {
		c.t.Fatalf("%s: record of the preparation left: %v", when, err)
	}
	waiting := 0
	for _, e := range c.tr.people.f.People {
		if e.Name == "" {
			continue
		}
		if p, _ := c.store.Get(e.ID); p.ScreenReader == nil || !c.tr.admitted.isAdmitted(e.ID) || c.tr.pending.NeedsCode(e.ID) {
			c.t.Fatalf("%s: %s not whole", when, e.Name)
		}
		if c.tr.pending.Exists(e.ID) {
			waiting++
		}
	}
	if len(names) > 1 && waiting != 2 {
		c.t.Fatalf("%s: data of %d people waiting", when, waiting)
	}
}

func TestOrganizationFileFillsTheComputer(t *testing.T) {
	c := newFilledComputer(t)
	unnamed := c.tr.people.Default()
	first, second := filePeople("Lucie", maxPersons), filePeople("Paul", maxPersons)
	if err := c.use(c.file(first...)); err != nil {
		t.Fatal(err)
	}
	c.whole("filled", namesOf(first))
	if !c.tr.people.WasRemoved(unnamed) || c.tr.people.Current() != "" {
		t.Fatal("the unnamed person not replaced")
	}
	c.start()
	c.resume()
	c.whole("started again", namesOf(first))
	// Another file: its people in place of those; then one without people,
	// the unnamed person again.
	if err := c.use(c.file(second...)); err != nil {
		t.Fatal(err)
	}
	c.whole("replaced", namesOf(second))
	if err := c.use(c.file()); err != nil {
		t.Fatal(err)
	}
	c.whole("without people", []string{""})
	c.start()
	c.resume()
	c.whole("without people, started again", []string{""})
	if err := c.use(c.file(first...)); err != nil {
		t.Fatal(err)
	}
	c.whole("filled again", namesOf(first))
}

// A file that forbids the import still brings its people, and the file that
// replaces it on a new computer its own, the keys revoked kept; one that
// does not apply leaves the rules and the organization there.
func TestOrganizationFileForbidsImport(t *testing.T) {
	c := newFilledComputer(t)
	revoked := []string{strings.Repeat("ab", 32)}
	file := func(name string, people []policybundle.Person) []byte {
		t.Helper()
		c.at = c.at.Add(time.Minute)
		manifest, _, err := policybundle.SealArchive(policybundle.Archive{Purpose: "restore",
			Organization: &policy.Organization{Name: name}, Computer: &policy.Computer{Import: &policy.Setting[bool]{Imposed: true}}, People: people}, "", false)
		if err != nil {
			t.Fatal(err)
		}
		export := filepath.Join(c.kept, installmedia.OrganizationExportDir)
		if err := os.MkdirAll(export, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(export, policybundle.FileName), manifest, 0o600); err != nil {
			t.Fatal(err)
		}
		print := sha256.Sum256(manifest)
		return signedFile(t, c.key, print[:], c.at)
	}
	check := func(when, name string, people []policybundle.Person) {
		t.Helper()
		c.whole(when, namesOf(people))
		if c.store.Organization().Name != name || c.store.Computer().ImportAllowed() {
			t.Fatalf("%s: organization %q, import allowed %v", when, c.store.Organization().Name, c.store.Computer().ImportAllowed())
		}
	}
	first, second := filePeople("Lucie", 2), filePeople("Paul", 3)
	if err := c.use(file("Orga", first)); err != nil {
		t.Fatal(err)
	}
	check("first file", "Orga", first)
	if _, err := c.store.SetOrganization(policy.Organization{Name: "Orga", RevokedKeys: revoked}); err != nil {
		t.Fatal(err)
	}
	next := file("Orga 2", second)
	written := filepath.Join(c.dir, "policy", "organization.json")
	saved, err := os.ReadFile(written)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(written), os.MkdirAll(filepath.Join(written, "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := c.use(next); err == nil {
		t.Fatal("applied over a file that does not write")
	}
	check("second file not applied", "Orga", first)
	if err := errors.Join(os.RemoveAll(written), os.WriteFile(written, saved, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := c.use(next); err != nil {
		t.Fatal(err)
	}
	check("second file", "Orga 2", second)
	if !slices.Equal(c.store.Organization().RevokedKeys, revoked) {
		t.Fatal("revoked keys lost", c.store.Organization().RevokedKeys)
	}
}

// The place of the unnamed person is free for the people of a file alone:
// an import by the administrator still counts her.
func TestImportStillCountsTheUnnamedPerson(t *testing.T) {
	c := newFilledComputer(t)
	never := func([]string) error { t.Fatal("published"); return nil }
	if err := c.tr.people.Import(filePeople("Lucie", maxPersons), c.store, strings.Repeat("0", 32), never); !errors.Is(err, errPersonsFull) {
		t.Fatal(err)
	}
	c.whole("refused", []string{""})
}

// One person too many: the file is refused, nothing written.
func TestOrganizationFileTooManyPeople(t *testing.T) {
	c := newFilledComputer(t)
	if err := c.use(c.file(filePeople("Lucie", 2)...)); err != nil {
		t.Fatal(err)
	}
	// One more person put in an export by hand: read with as many as a
	// computer keeps, no longer past it.
	oneMore := func(n int) []byte {
		manifest, _, err := policybundle.SealArchive(policybundle.Archive{Purpose: "restore", Organization: &policy.Organization{Name: "Orga"}, People: filePeople("Paul", n)}, "", false)
		if err != nil {
			t.Fatal(err)
		}
		second := regexp.MustCompile(`\{\s*"key":\s*"paul1"`)
		if len(second.FindAll(manifest, -1)) != 1 {
			t.Fatal("person not found in the manifest")
		}
		return second.ReplaceAllFunc(manifest, func(found []byte) []byte {
			return append([]byte(`{"key":"extra","name":"Extra","policy":{}},`), found...)
		})
	}
	if _, err := policybundle.Open(oneMore(maxPersons-1), ""); err != nil {
		t.Fatal(err)
	}
	manifest := oneMore(maxPersons)
	if _, err := policybundle.Open(manifest, ""); err == nil {
		t.Fatal("export of 33 people read")
	}
	print := sha256.Sum256(manifest)
	export := filepath.Join(c.kept, installmedia.OrganizationExportDir, policybundle.FileName)
	if err := os.WriteFile(export, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	before := treeOf(t, c.dir)
	if err := c.use(signedFile(t, c.key, print[:], c.at.Add(time.Minute))); err == nil {
		t.Fatal("33 people accepted")
	}
	if !reflect.DeepEqual(before, treeOf(t, c.dir)) {
		t.Fatal("something written")
	}
}

// treeOf is every file under dir, by its path.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		files[path] = string(raw)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// cutBy runs do, which must be cut by a panic of errCut.
func cutBy(t *testing.T, do func() error) {
	t.Helper()
	defer func() {
		if r := recover(); r != errCut {
			t.Fatalf("not cut: %v", r)
		}
	}()
	err := do()
	t.Fatalf("not cut: %v", err)
}

var errCut = errors.New("cut")

// failRegistrySync fails the directory sync after the new people appear on
// disk. A power cut may leave either that file or the previous one.
func failRegistrySync(t *testing.T, path string) {
	t.Helper()
	former := syncDirectory
	t.Cleanup(func() { syncDirectory = former })
	syncDirectory = func(dir string) error {
		if dir == filepath.Dir(path) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "Lucie 0") {
				syncDirectory = former
				return errors.New("registry directory sync failed")
			}
		}
		return former(dir)
	}
}

func TestOrganizationFileRegistrySyncFailure(t *testing.T) {
	for _, previous := range []bool{false, true} {
		t.Run(fmt.Sprintf("previous=%v", previous), func(t *testing.T) {
			c := newFilledComputer(t)
			people := filePeople("Lucie", 2)
			for i := range people {
				people[i].Policy.USB = &policy.Setting[policy.Permission]{Imposed: true, Value: false}
			}
			raw := c.file(people...)
			path := c.tr.people.path
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			failRegistrySync(t, path)
			if err := c.use(raw); !errors.Is(err, errRegistrySync) {
				t.Fatalf("sync failure: %v", err)
			}
			if !slices.Equal(c.names(), namesOf(people)) {
				t.Fatal("registry in memory disagrees with the renamed file")
			}
			if previous {
				if err := os.WriteFile(path, before, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			c.start()
			c.resume()
			c.whole("resumed", namesOf(people))
			for _, p := range c.tr.people.List() {
				off, imposed := switchOff(false, false, c.store.Effective(p.Id).Normalized().USB)
				if !off || !imposed {
					t.Fatal("USB restriction lost")
				}
			}
		})
	}
}

// Until the registry lasts, a restart may need the previous people's
// activation codes and data. Neither cleanup at startup may remove them.
func TestOrganizationFileRetainsPreviousPeopleOnSyncFailure(t *testing.T) {
	c := newFilledComputer(t)
	if err := c.use(c.file(filePeople("Paul", 1)...)); err != nil {
		t.Fatal(err)
	}
	old := c.tr.people.Current()
	raw := c.file(filePeople("Lucie", 2)...)
	failRegistrySync(t, c.tr.people.path)
	if err := c.use(raw); !errors.Is(err, errRegistrySync) {
		t.Fatal(err)
	}
	failure := errors.New("disk still failing")
	syncDirectory = func(string) error { return failure }
	if err := openKeptPeople(c.kept, c.tr); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	d := personDeletion{transfers: c.tr}
	if err := d.Resume(t.Context()); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	codes, err := (keptCodes{path: filepath.Join(c.kept, keptCodesName)}).read()
	if err != nil || codes[old] == "" || !c.tr.pending.Exists(old) || !c.tr.admitted.isAdmitted(old) {
		t.Fatalf("previous person lost: %v", err)
	}
}

// cutAtPublication cuts once everyone is prepared, right before the write
// that brings them (publishTransfer).
type cutAtPublication struct{ context.Context }

func (c cutAtPublication) Value(key any) any {
	if key == (transferRunKey{}) {
		if trace := string(debug.Stack()); strings.Contains(trace, "publishTransfer") && strings.Contains(trace, "importKeptPeople") {
			panic(errCut)
		}
	}
	return c.Context.Value(key)
}

// Cut while the people are prepared or just once they are on the computer,
// or refused by the disk: the people before stay whole until all the new
// ones take their place, the next start ends it, and nothing is left of
// what was prepared for no one.
func TestOrganizationFilePeopleCut(t *testing.T) {
	people := filePeople("Lucie", maxPersons)
	cutAtCode := func(n int) func(*filledComputer) {
		return func(c *filledComputer) {
			draw, drawn := c.tr.admitted.newCode, 0
			c.tr.admitted.newCode = func() (string, error) {
				if drawn++; drawn == n {
					panic(errCut)
				}
				return draw()
			}
		}
	}
	for _, step := range []struct {
		name string
		cut  func(*filledComputer)
		come bool
	}{
		{"first person", cutAtCode(1), false},
		{"middle", cutAtCode(maxPersons / 2), false},
		{"last person", cutAtCode(maxPersons), false},
		{"before the write", func(c *filledComputer) { c.ctx = cutAtPublication{c.ctx} }, false},
		{"once there", func(c *filledComputer) { c.published = func() { panic(errCut) } }, true},
	} {
		for _, filled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, filled before %v", step.name, filled), func(t *testing.T) {
				c, before := newFilledComputer(t), []string{""}
				if filled {
					former := filePeople("Paul", maxPersons)
					before = namesOf(former)
					if err := c.use(c.file(former...)); err != nil {
						t.Fatal(err)
					}
				}
				raw := c.file(people...)
				step.cut(c)
				cutBy(t, func() error { return c.use(raw) })
				c.start()
				want := before
				if step.come {
					want = namesOf(people)
				}
				if !reflect.DeepEqual(c.names(), want) {
					t.Fatalf("people after the cut: %v", c.names())
				}
				c.resume()
				c.whole("ended", namesOf(people))
				c.start()
				c.resume()
				c.whole("started again", namesOf(people))
			})
		}
	}
	t.Run("disk", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes anywhere")
		}
		c := newFilledComputer(t)
		unnamed := c.tr.people.Default()
		draw, drawn := c.tr.admitted.newCode, 0
		blocked := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(blocked, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		path := c.tr.people.path
		c.tr.admitted.newCode = func() (string, error) {
			if drawn++; drawn == maxPersons {
				// persons.json alone can no longer be written.
				c.tr.people.path = filepath.Join(blocked, "persons.json")
			}
			return draw()
		}
		if err := c.use(c.file(people...)); err == nil {
			t.Fatal("made without being kept")
		}
		c.tr.people.path = path
		if c.tr.people.Current() != unnamed {
			t.Fatal("the unnamed person lost")
		}
		c.whole("refused by the disk", []string{""})
		c.start()
		c.resume()
		c.whole("ended", namesOf(people))
	})
}

// Asked again after a write not known to last, the registry is not told
// kept until its directory is synchronised.
func TestRegistryRetrySyncs(t *testing.T) {
	c := newFilledComputer(t)
	if err := c.use(c.file(filePeople("Paul", 1)...)); err != nil {
		t.Fatal(err)
	}
	former, failure := syncDirectory, errors.New("disk still failing")
	t.Cleanup(func() { syncDirectory = former })
	syncDirectory = func(string) error { return failure }
	if err := c.tr.people.RestoreDefault(); !errors.Is(err, errRegistrySync) {
		t.Fatal(err)
	}
	if err := c.tr.people.RestoreDefault(); !errors.Is(err, failure) {
		t.Fatalf("told kept: %v", err)
	}
	syncDirectory = former
	if err := c.tr.people.RestoreDefault(); err != nil {
		t.Fatal(err)
	}
}
