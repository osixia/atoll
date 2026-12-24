package envlist

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletfile"
)

var base = []string{"debian", "ubuntu", "internet", "windows", "islet-1", "islet-2", "builder"}

// Without a file, the environments of base keep the indices of their
// order, as before the list; written once, it is read back the same.
func TestOpenNumbersTheBaseInOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, err := Open(path, base)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range base {
		if index, ok := l.Index(id); !ok || index != i {
			t.Fatalf("%s: index %d, %t", id, index, ok)
		}
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file %v, %v", info, err)
	}
	again, err := Open(path, base)
	if err != nil || !slices.Equal(again.IDs(), base) {
		t.Fatalf("read back %v, %v", again.IDs(), err)
	}
}

// An islet added takes the lowest free index and an identifier drawn at
// random; removing one moves no other, and its index is given again later,
// never its identifier.
func TestAddAndRemoveMoveNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian", "ubuntu"})
	a, err := l.Add(Identity{Person: "p1"}, nil)
	if err != nil || !agentipc.ValidIsletID(a.ID) || a.Index != 2 || !a.Islet {
		t.Fatalf("first islet %+v, %v", a, err)
	}
	b, _ := l.Add(Identity{Person: "p1"}, nil)
	if !agentipc.ValidIsletID(b.ID) || b.ID == a.ID || b.Index != 3 {
		t.Fatalf("second islet %+v", b)
	}
	if err := l.Remove(a.ID); err != nil {
		t.Fatal(err)
	}
	if index, _ := l.Index(b.ID); index != 3 {
		t.Fatalf("an islet moved: %d", index)
	}
	// The removed identifier, still named elsewhere, is never drawn again.
	c, _ := l.Add(Identity{Person: "p1"}, func(id string) bool { return id == a.ID })
	if !agentipc.ValidIsletID(c.ID) || c.ID == a.ID || c.ID == b.ID || c.Index != 2 {
		t.Fatalf("freed place not given again: %+v", c)
	}
	if l.Remove("debian") == nil || l.Remove("nope") == nil {
		t.Fatal("removed an environment of base or an unknown one")
	}
	again, _ := Open(path, []string{"debian", "ubuntu"})
	if index, ok := again.Index(b.ID); !ok || index != 3 {
		t.Fatalf("not kept: %d, %t", index, ok)
	}
}

// The identifier is drawn again while the list or known names it, and the
// addition is refused rather than give one taken.
func TestAddDrawsAnIdentifierNoOneNames(t *testing.T) {
	l, _ := Open(filepath.Join(t.TempDir(), "environments.json"), []string{"debian"})
	var asked []string
	e, err := l.Add(Identity{Person: "p1"}, func(id string) bool {
		asked = append(asked, id)
		return len(asked) < 3
	})
	if err != nil || len(asked) != 3 || e.ID != asked[2] || !agentipc.ValidIsletID(e.ID) {
		t.Fatalf("%+v, %v, %v", e, asked, err)
	}
	if _, err := l.Add(Identity{Person: "p1"}, func(string) bool { return true }); err == nil {
		t.Fatal("added under an identifier named elsewhere")
	}
	if len(l.IDs()) != 2 {
		t.Fatalf("refused addition kept: %v", l.IDs())
	}
	// Drawn uniformly from the whole alphabet.
	seen := map[rune]bool{}
	for range 200 {
		id, err := l.newID(nil)
		if err != nil || !agentipc.ValidIsletID(id) {
			t.Fatal(id, err)
		}
		for _, r := range id[len(IsletPrefix):] {
			seen[r] = true
		}
	}
	if len(seen) != len(isletIDAlphabet) {
		t.Fatalf("%d characters drawn", len(seen))
	}
}

// Defining is written before the VM is defined, cleared once it is bound,
// and only for an islet of its person.
func TestBeginDefineUntilBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian"})
	e, _ := l.Add(Identity{Person: "p1"}, nil)
	if l.BeginDefine(e.ID, "p2") == nil || l.BeginDefine("debian", "p1") == nil || l.BeginDefine("nope", "p1") == nil {
		t.Fatal("defining recorded for another")
	}
	if err := l.BeginDefine(e.ID, "p1"); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path, []string{"debian"})
	if err != nil || !again.Entries()[1].Defining {
		t.Fatalf("not written: %+v, %v", again.Entries(), err)
	}
	if err := l.BindDomain(e.ID, "p1", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 64001); err != nil {
		t.Fatal(err)
	}
	if got := l.Entries()[1]; got.Defining || got.DomainUUID == "" {
		t.Fatalf("still defining once bound: %+v", got)
	}
	if l.BeginDefine(e.ID, "p1") == nil {
		t.Fatal("defining a bound islet again")
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"entries":[{"id":"debian","index":0,"defining":true}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, []string{"debian"}); err == nil {
		t.Fatal("an environment of base defining")
	}
}

// An environment of base added later takes a free index, without moving
// those already numbered.
func TestOpenAddsANewEnvironmentOfBase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian"})
	added, _ := l.Add(Identity{Person: "p1"}, nil)
	l2, err := Open(path, []string{"debian", "ubuntu"})
	if err != nil {
		t.Fatal(err)
	}
	if index, _ := l2.Index("ubuntu"); index != 2 {
		t.Fatalf("ubuntu at %d", index)
	}
	if index, _ := l2.Index(added.ID); index != 1 {
		t.Fatalf("islet moved to %d", index)
	}
}

// An environment of base no longer given is no longer trusted, its index
// freed; the others, and the islets added, keep theirs.
func TestOpenForgetsAnEnvironmentOfBaseNoLongerGiven(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian", "ubuntu", "internet", "windows"})
	added, _ := l.Add(Identity{Person: "p1"}, nil)
	l2, err := Open(path, []string{"windows"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"debian", "ubuntu", "internet"} {
		if _, ok := l2.Index(id); ok {
			t.Fatalf("%s still trusted", id)
		}
	}
	if index, _ := l2.Index("windows"); index != 3 {
		t.Fatalf("windows moved to %d", index)
	}
	if index, ok := l2.Index(added.ID); !ok || index != added.Index {
		t.Fatalf("islet moved: %d, %t", index, ok)
	}
	if next, _ := l2.Add(Identity{Person: "p1"}, nil); next.Index != 0 {
		t.Fatalf("freed index not given again: %+v", next)
	}
	if again, _ := Open(path, []string{"windows"}); slices.Contains(again.IDs(), "debian") {
		t.Fatal("not written")
	}
}

// A file from elsewhere is refused: unknown field, twice the same index or
// identifier, a reserved index.
func TestOpenRefusesABadFile(t *testing.T) {
	for _, data := range []string{
		`{"version":1,"entries":[{"id":"debian","index":0,"extra":1}]}`,
		`{"version":1,"entries":[{"id":"debian","index":0},{"id":"ubuntu","index":0}]}`,
		`{"version":1,"entries":[{"id":"debian","index":0},{"id":"debian","index":1}]}`,
		`{"version":1,"entries":[{"id":"debian","index":62}]}`,
		`{"version":1,"entries":[{"id":"../x","index":1}]}`,
		`{"version":2,"entries":[]}`,
		`{"version":1,"entries":[]} {}`,
	} {
		path := filepath.Join(t.TempDir(), "environments.json")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, nil); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
}

// The list fills up to its bound, then refuses.
func TestAddStopsAtTheBound(t *testing.T) {
	l, _ := Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	for range HostIndex {
		if _, err := l.Add(Identity{Person: "p1"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Add(Identity{Person: "p1"}, nil); err == nil {
		t.Fatal("added beyond the bound")
	}
}

// An islet keeps the publisher and the islet it was added with, read back
// the same; an identity half given or malformed is refused, as a file that
// gives one to an environment of base.
func TestIdentityKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian"})
	key := strings.Repeat("12", 32)
	a, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "internet", PublisherKey: key}, nil)
	if err != nil || a.Publisher != "osixia" || a.PublisherIslet != "internet" {
		t.Fatalf("added %+v, %v", a, err)
	}
	for _, bad := range []Identity{{Publisher: "osixia"}, {Islet: "internet"}, {Publisher: "Osixia", Islet: "internet"}, {Publisher: "osixia", Islet: "a/b"}} {
		if _, err := l.Add(bad, nil); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	again, err := Open(path, []string{"debian"})
	if err != nil {
		t.Fatal(err)
	}
	if e := again.Entries(); len(e) != 2 || e[1].Publisher != "osixia" || e[1].PublisherIslet != "internet" || e[1].PublisherKey != key {
		t.Fatalf("read back %+v", e)
	}
	os.WriteFile(path, []byte(`{"version":1,"entries":[{"id":"debian","index":0,"publisher":"osixia","publisherIslet":"debian"}]}`), 0o600)
	if _, err := Open(path, []string{"debian"}); err == nil {
		t.Fatal("an environment of base with an identity accepted")
	}
}

// An instance name is kept with a verified islet only, given to one islet
// at most, and read back the same; a file that gives it twice is refused.
func TestInstanceKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian"})
	a, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Instance: "travail"}, nil)
	if err != nil || a.Instance != "travail" {
		t.Fatalf("added %+v, %v", a, err)
	}
	if _, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Instance: "travail"}, nil); !errors.Is(err, ErrInstanceTaken) {
		t.Fatalf("a name given twice: %v", err)
	}
	for _, bad := range []Identity{{Instance: "perso"}, {Publisher: "osixia", Islet: "debian", Instance: "Perso"}} {
		if _, err := l.Add(bad, nil); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian"}, nil); err != nil {
		t.Fatalf("an instance without name: %v", err)
	}
	again, err := Open(path, []string{"debian"})
	if err != nil || again.Entries()[1].Instance != "travail" {
		t.Fatalf("read back %+v, %v", again.Entries(), err)
	}
	os.WriteFile(path, []byte(`{"version":1,"entries":[{"id":"debian","index":0},{"id":"islet-1","index":1,"islet":true,"publisher":"osixia","publisherIslet":"debian","instance":"travail"},{"id":"islet-2","index":2,"islet":true,"publisher":"osixia","publisherIslet":"debian","instance":"travail"}]}`), 0o600)
	if _, err := Open(path, []string{"debian"}); err == nil {
		t.Fatal("a name given twice in the file accepted")
	}
}

func TestManagedRestoreProtectedUntilStartOrReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := l.BindDomain(e.ID, e.Person, uuid, 1001); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		t.Helper()
		if err := l.BeginManagedRestore(e.ID, e.Person, uuid); err != nil {
			t.Fatal(err)
		}
		if got := l.Entries()[0]; !got.Fresh || !got.Used() || got.InBaseState() {
			t.Fatalf("import left disk replaceable or not resumable: %+v", got)
		}
	}
	restore()
	l, err = Open(path, nil)
	if err != nil || !l.Entries()[0].Used() {
		t.Fatalf("lost imported work across restart: %v", err)
	}
	restore()
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, false); err != nil || l.Entries()[0].Restored || !l.Entries()[0].Used() {
		t.Fatalf("first start: %v", err)
	}
	if l.BeginManagedRestore(e.ID, e.Person, uuid) == nil {
		t.Fatal("continued import after start")
	}
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, true); err != nil {
		t.Fatal(err)
	}
	restore()
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, true); err != nil || !l.Entries()[0].InBaseState() {
		t.Fatalf("reset: %v", err)
	}
	restore()
	if err := l.Renewed(e.ID, "2", false, false, isletfile.Limits{}, "", "", false, 1); err != nil || !l.Entries()[0].InBaseState() {
		t.Fatalf("renewal: %v", err)
	}
}

func TestManagedFreshRequiresDomainAndDurableWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := l.BindDomain(e.ID, e.Person, uuid, 1001); err != nil {
		t.Fatal(err)
	}
	if l.SetManagedFresh(e.ID, "p2", uuid, false) == nil || l.SetManagedFresh(e.ID, e.Person, "other", false) == nil {
		t.Fatal("wrong owner or domain accepted")
	}
	l.path = filepath.Join(path, "unwritable")
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, false); err == nil || !l.Entries()[0].Fresh {
		t.Fatal("an unsuccessful write must still be retried on the next start")
	}
	l.path = path
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, false); err != nil {
		t.Fatal(err)
	}
	l.path = filepath.Join(path, "unwritable")
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, false); err != nil {
		t.Fatal("a later start wrote the same state again")
	}
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, true); err == nil || !l.Entries()[0].Used() {
		t.Fatal("reset not saved, disk marked fresh")
	}
	l.unsynced = true // a reset renamed but its directory sync failed
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, false); err == nil {
		t.Fatal("allowed a start with an uncertain on-disk state")
	}
	l.path = path
	if err := l.SetManagedFresh(e.ID, e.Person, uuid, false); err != nil || l.unsynced {
		t.Fatal("first use not saved again")
	}
}

// An islet of a publisher is in its state of base until it runs, again
// once reset; one that starts afresh always; one unverified, or of a list
// written before, never. Kept across a reopening.
func TestStateOfBase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, err := Open(path, base)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Version: "2026.11.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	internet, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "internet", Version: "2026.11.1", Ephemeral: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	own, err := l.Add(Identity{Person: "p1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !fresh.InBaseState() || !internet.InBaseState() || own.InBaseState() {
		t.Fatalf("added: %+v %+v %+v", fresh, internet, own)
	}
	if err := l.Opened([]string{fresh.ID, internet.ID, own.ID, "debian"}); err != nil {
		t.Fatal(err)
	}
	l, err = Open(path, base)
	if err != nil {
		t.Fatal(err)
	}
	state := func(id string) bool {
		i := slices.IndexFunc(l.Entries(), func(e Entry) bool { return e.ID == id })
		return l.Entries()[i].InBaseState()
	}
	if state(fresh.ID) || !state(internet.ID) {
		t.Fatal("run, an islet stayed in its state of base, or one that starts afresh left it")
	}
	if err := l.Reset(fresh.ID); err != nil || !state(fresh.ID) {
		t.Fatalf("reset: %v", err)
	}
	if l.Reset("debian") == nil {
		t.Fatal("an environment of base reset")
	}
	// A version on an islet unverified, or one a manifest could not give,
	// is refused.
	if _, err := l.Add(Identity{Person: "p1", Version: "1"}, nil); err == nil {
		t.Fatal("a version without a publisher")
	}
	if _, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "x", Version: "1 2"}, nil); err == nil {
		t.Fatal("an invalid version")
	}
	// A list written before: its islets are taken as used.
	old := filepath.Join(t.TempDir(), "environments.json")
	if err := os.WriteFile(old, []byte(`{"version":1,"entries":[{"id":"islet-1","index":0,"islet":true,"publisher":"osixia","publisherIslet":"debian"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err = Open(old, nil)
	if err != nil || l.Entries()[0].InBaseState() {
		t.Fatalf("former list: %v %+v", err, l.Entries())
	}
}

// An islet is served to its person alone, those of base to all; an
// instance of the policy is once by person.
func TestServes(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "list.json"), []string{"base"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Add(Identity{Person: "alice", Publisher: "osixia", Islet: "internet", Instance: "travail"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Serves(a.ID, "alice") || l.Serves(a.ID, "bob") || !l.Serves("base", "bob") || l.Serves("unknown", "alice") {
		t.Fatal("served to the wrong person")
	}
	if _, err := l.Add(Identity{Person: "bob", Publisher: "osixia", Islet: "internet", Instance: "travail"}, nil); err != nil {
		t.Fatalf("instance of another person: %v", err)
	}
	if _, err := l.Add(Identity{Person: "alice", Publisher: "osixia", Islet: "internet", Instance: "travail"}, nil); !errors.Is(err, ErrInstanceTaken) {
		t.Fatalf("instance twice: %v", err)
	}
	if _, err := l.Add(Identity{}, nil); err == nil {
		t.Fatal("islet without person")
	}
}

// A renewal keeps what the islet was, in its state of base after; going back
// puts it again, worked in; the former version can be dropped.
func TestBackupWishSurvivesReopening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.json")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Both are unsigned. The first entry omits backups, as in older files.
	for _, allow := range []bool{false, true} {
		if _, err := l.Add(Identity{Person: "p1", Backups: allow}, nil); err != nil {
			t.Fatal(err)
		}
	}
	again, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := again.Entries()
	if len(got) != 2 || got[0].AllowsBackups() || !got[1].AllowsBackups() {
		t.Fatalf("unexpected backup permissions: %+v", got)
	}
	got[1].Ephemeral = true
	if got[1].AllowsBackups() || (Entry{Backups: true}).AllowsBackups() {
		t.Fatal("ephemeral or built-in environment granted backup permission")
	}
}

func TestRenewed(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "list.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	added, err := l.Add(Identity{Publisher: "osixia", Islet: "bureau", Version: "1", Backups: true, Limits: isletfile.Limits{NoReset: true}, Image: a, Person: "p1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := added.ID
	if err := l.Renewed(id, "2", false, false, isletfile.Limits{NoRemoval: true}, b, "", true, 100); err != nil {
		t.Fatal(err)
	}
	e := l.Entries()[0]
	if e.Backups || e.Limits != (isletfile.Limits{NoRemoval: true}) || !e.Fresh || e.Version != "2" || e.Previous == nil || e.Previous.Version != "1" || e.Previous.Image != a || e.Previous.KeptUnix != 100 {
		t.Fatalf("%+v %+v", e, e.Previous)
	}
	if err := l.Reverted(id); err != nil {
		t.Fatal(err)
	}
	if e := l.Entries()[0]; !e.Backups || e.Limits != (isletfile.Limits{NoReset: true}) || e.Fresh || e.Version != "1" || e.Image != a || e.Previous != nil {
		t.Fatalf("%+v", e)
	}
	if err := l.Reverted(id); err == nil {
		t.Fatal("went back to nothing")
	}
	l.Renewed(id, "2", false, false, isletfile.Limits{}, b, "", true, 200)
	if err := l.DropPrevious(id); err != nil || l.Entries()[0].Previous != nil {
		t.Fatal(err)
	}
}

// The system of the manifest is kept with the islet, read back the same;
// another value than linux or windows is refused.
func TestAddKeepsTheSystem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian"})
	a, err := l.Add(Identity{Person: "p1", System: "windows"}, nil)
	if err != nil || a.System != "windows" {
		t.Fatalf("islet %+v, %v", a, err)
	}
	if _, err := l.Add(Identity{Person: "p1", System: "macos"}, nil); err == nil {
		t.Fatal("an unknown system accepted")
	}
	again, _ := Open(path, []string{"debian"})
	if i := slices.IndexFunc(again.Entries(), func(e Entry) bool { return e.ID == a.ID }); i < 0 || again.Entries()[i].System != "windows" {
		t.Fatalf("system not kept: %+v", again.Entries())
	}
}

// The date of the catalog that offered an islet of a publisher is kept from
// its addition, read back the same; an islet without a publisher has none.
func TestAddKeepsTheCatalogDate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, _ := Open(path, []string{"debian"})
	a, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "internet", Version: "1", CatalogGenerated: 1800000000}, nil)
	if err != nil || a.CatalogGenerated != 1800000000 {
		t.Fatalf("islet %+v, %v", a, err)
	}
	if _, err := l.Add(Identity{Person: "p1", CatalogGenerated: 1800000000}, nil); err == nil {
		t.Fatal("a catalog date without a publisher accepted")
	}
	again, _ := Open(path, []string{"debian"})
	if i := slices.IndexFunc(again.Entries(), func(e Entry) bool { return e.ID == a.ID }); i < 0 || again.Entries()[i].CatalogGenerated != 1800000000 {
		t.Fatalf("date not kept: %+v", again.Entries())
	}
	if err := again.CatalogSeen(a.ID, 1700000000); err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(again.Entries(), func(e Entry) bool { return e.ID == a.ID }); again.Entries()[i].CatalogGenerated != 1800000000 {
		t.Fatal("the date went down")
	}
}

// TestEveryIsletHasAnInstance: an islet added without a name of the policy
// receives one drawn at random, apart from those of its person; one written
// without, before, receives it at the opening, and keeps it.
func TestEveryIsletHasAnInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, err := Open(path, []string{"internet"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Add(Identity{Person: "p1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := l.Add(Identity{Person: "p1"}, nil)
	named, _ := l.Add(Identity{Person: "p1", Instance: "travail"}, nil)
	if len(a.Instance) != 16 || a.Instance == b.Instance || named.Instance != "travail" {
		t.Fatalf("instances %q %q %q", a.Instance, b.Instance, named.Instance)
	}
	if got := l.Instances("p1"); len(got) != 3 || got[a.ID] != a.Instance || len(l.Instances("p2")) != 0 {
		t.Fatalf("instances of p1 %v", got)
	}
	// Written before the names drawn: given at the opening, then kept.
	raw, _ := os.ReadFile(path)
	without := strings.ReplaceAll(string(raw), `"instance":"`+a.Instance+`",`, "")
	if without == string(raw) {
		t.Fatalf("instance not found in %s", raw)
	}
	raw = []byte(without)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path, []string{"internet"})
	if err != nil {
		t.Fatal(err)
	}
	given := again.Instances("p1")[a.ID]
	if len(given) != 16 {
		t.Fatalf("instance given at the opening %q", given)
	}
	if third, _ := Open(path, []string{"internet"}); third.Instances("p1")[a.ID] != given {
		t.Fatal("instance not kept")
	}
}

func TestARMArchitecturePersistsAcrossUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Add(Identity{Person: "p1", System: "linux", Architecture: "arm64", Publisher: "osixia", Islet: "internet", Version: "1", Ephemeral: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Updated(e.ID, "2", true, false, isletfile.Limits{}, "", ""); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries := again.Entries()
	if len(entries) != 1 || entries[0].Arch() != "arm64" || entries[0].Version != "2" {
		t.Fatalf("entries: %+v", entries)
	}
}

func TestRevertTransactionSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.json")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "internet", Version: "1", Image: strings.Repeat("a", 64)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Renewed(e.ID, "2", false, true, isletfile.Limits{}, strings.Repeat("b", 64), "", true, 100); err != nil {
		t.Fatal(err)
	}
	id, err := l.BeginRevert(e.ID)
	if err != nil || len(id) != 32 {
		t.Fatalf("transaction: %q %v", id, err)
	}
	again, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Entries()[0].Backups {
		t.Fatal("backup permission lost on restart")
	}
	retry, err := again.BeginRevert(e.ID)
	if err != nil || retry != id {
		t.Fatalf("lost transaction: %q %v", retry, err)
	}
	if err = again.Reverted(e.ID); err != nil {
		t.Fatal(err)
	}
	if again.Entries()[0].Backups {
		t.Fatal("former version inherited backup permission")
	}
	if _, err = again.BeginRevert(e.ID); err == nil {
		t.Fatal("authorized a second revert without a previous version")
	}
}

// The service of an islet seen once is kept across a reopening, recorded
// only for its owner and its domain; an unwritten change is undone.
func TestGuestServiceKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := l.BindDomain(e.ID, e.Person, uuid, 1001); err != nil {
		t.Fatal(err)
	}
	if l.SetGuestService(e.ID, "p2", uuid, true) == nil || l.SetGuestService(e.ID, e.Person, "other", true) == nil {
		t.Fatal("wrong owner or domain accepted")
	}
	l.path = filepath.Join(path, "unwritable")
	if err := l.SetGuestService(e.ID, e.Person, uuid, true); err == nil || l.Entries()[0].GuestService {
		t.Fatal("an unwritten service kept")
	}
	l.path = path
	if err := l.SetGuestService(e.ID, e.Person, uuid, true); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Entries()[0].GuestService {
		t.Fatal("service forgotten at reopening")
	}
	if err := again.SetGuestService(e.ID, e.Person, uuid, false); err != nil || again.Entries()[0].GuestService {
		t.Fatal("service not forgotten")
	}
}
