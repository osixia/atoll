package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"time"
)

// The first start makes one person, kept; a file that is not one is refused.
func TestPersons(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persons.json")
	p, err := openPersons(path)
	if err != nil {
		t.Fatal(err)
	}
	if !validPersonID(p.Current()) || len(p.Current()) != 16 {
		t.Fatalf("person %q", p.Current())
	}
	again, err := openPersons(path)
	if err != nil || again.Current() != p.Current() {
		t.Fatalf("not kept: %q, %v", again.Current(), err)
	}
	if err := p.SetStart(&agentv1.StartChoice{Welcomed: true}); err != nil {
		t.Fatal(err)
	}
	if again, _ := openPersons(path); !again.Start().Welcomed {
		t.Fatalf("start not kept: %v", again.Start())
	}
	// A file with the former fields of the first start still opens, and
	// loses them.
	if err := os.WriteFile(path, []byte(`{"version":1,"people":[{"id":"aaaaaaaaaaaaaaaa","start":{"welcomed":true,"declined":true,"wanted":true,"islets":["osixia/internet"]}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err = openPersons(path)
	if err != nil || !again.Start().Welcomed {
		t.Fatalf("file of before: %v, %v", again, err)
	}
	if err := again.save(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	for _, former := range []string{"declined", "wanted", "islets"} {
		if bytes.Contains(data, []byte(former)) {
			t.Fatalf("%s kept: %s", former, data)
		}
	}
	for _, bad := range []string{`{"version":1,"people":[]}`, `{"version":1,"people":[{"id":"../x"}]}`, `{"version":1,"people":[{"id":"a"},{"id":"a"}]}`, `{"version":2,"people":[{"id":"a"}]}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := openPersons(path); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

type owners map[string]string

func (o owners) Index(id string) (int, bool)        { _, ok := o[id]; return 0, ok }
func (o owners) Instances(string) map[string]string { return nil }
func (o owners) Serves(id, person string) bool {
	owner, ok := o[id]
	return ok && (owner == "" || owner == person)
}

// A request that names an islet of another person is refused, whatever the
// field; one of the person, of base, or what is not an environment passes.
func TestWithOwnIslets(t *testing.T) {
	passed := 0
	call := withOwnIslets(func(context.Context, *agentv1.Request) *agentv1.Response {
		passed++
		return &agentv1.Response{}
	}, owners{"islet-00000001": "alice", "islet-00000002": "bob", "base": ""}, func() string { return "alice" })
	ctx := context.Background()
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_REMOVE_ISLET, Environment: "islet-00000002"},
		{Action: agentv1.Action_ACTION_SET_RUNNING, Running: []string{"islet-00000001", "islet-00000002"}},
		{Action: agentv1.Action_ACTION_SEND_FILES, FileSend: &agentv1.FileSend{Source: "islet-00000001", Destination: "islet-00000002"}},
		{Action: agentv1.Action_ACTION_SEND_CLIPBOARD, ClipboardSend: &agentv1.ClipboardSend{Source: "islet-00000002", Destination: "islet-00000001"}},
		{Action: agentv1.Action_ACTION_UPDATE_ISLET, IsletUpdateOffers: []*agentv1.IsletUpdateOffer{{Environment: "islet-00000002"}}},
	} {
		passed = 0
		if response := call(ctx, r); response.Error != "Îlot inconnu." || passed != 1 {
			t.Fatalf("%v passed: %v", r.Action, response)
		}
	}
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_REMOVE_ISLET, Environment: "islet-00000001"},
		{Action: agentv1.Action_ACTION_USB_ATTACH, Environment: "base"},
		{Action: agentv1.Action_ACTION_SET_USES, Environment: "wg-travail"},
	} {
		if response := call(ctx, r); response.Error != "" {
			t.Fatalf("%v refused: %v", r.Action, response)
		}
	}
}

// Every response leaves out the islets of another person, whatever the
// field, those of the person, of base and what is not an environment
// staying; the state of the layer below is not changed.
func TestOwnResponses(t *testing.T) {
	vpn := &agentv1.Vpn{Id: "wg-travail", Uses: []*agentv1.Use{{Environment: "islet-00000001"}, {Environment: "islet-00000002"}}}
	taps := map[string]string{"islet-00000001": "tap1", "islet-00000002": "tap2", "base": "tap0"}
	call := withOwnIslets(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{
			EnvironmentTaps: taps, NoNetwork: []string{"islet-00000002", "base"}, LocalNetwork: []string{"islet-00000001"},
			NoWired: []string{"islet-00000002"}, NoWifi: []string{"islet-00000002"}, CaptureAllowed: []string{"islet-00000002"}, TunnelsOnly: []string{"islet-00000002"},
			Vpns:                  []*agentv1.Vpn{vpn},
			Places:                []*agentv1.Place{{Id: "bureau", Uses: []*agentv1.Use{{Environment: "islet-00000002"}}}},
			UsbVm:                 &agentv1.UsbVm{Devices: []*agentv1.UsbDevice{{BusId: "1-1", Environment: "islet-00000002"}, {BusId: "1-2", Environment: "islet-00000001"}}},
			FileSends:             []*agentv1.FileSendState{{Source: "islet-00000001", Destination: "islet-00000002"}, {Source: "islet-00000001", Destination: "base"}},
			IsletUpdateCandidates: []*agentv1.IsletUpdateCandidate{{Environment: "islet-00000002"}, {Environment: "islet-00000001"}},
			DeviceRules:           &agentv1.DeviceRules{Islets: map[string]*agentv1.IsletDeviceRules{"islet-00000002": {}, "islet-00000001": {}}},
			Archipelagos:          &agentv1.Archipelagos{Islets: map[string]string{"islet-00000002": "a", "islet-00000001": "b"}, Open: []string{"islet-00000002"}},
			Islet:                 "islet-00000002",
		}
	}, owners{"islet-00000001": "alice", "islet-00000002": "bob", "base": ""}, func() string { return "alice" })
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if _, ok := r.EnvironmentTaps["islet-00000002"]; ok || len(r.EnvironmentTaps) != 2 || len(r.NoNetwork) != 1 || r.NoNetwork[0] != "base" || len(r.LocalNetwork) != 1 ||
		len(r.NoWired)+len(r.NoWifi)+len(r.CaptureAllowed)+len(r.TunnelsOnly) != 0 {
		t.Fatalf("lists: %v", r)
	}
	if len(r.Vpns[0].Uses) != 1 || r.Vpns[0].Uses[0].Environment != "islet-00000001" || len(r.Places[0].Uses) != 0 {
		t.Fatalf("uses: %v %v", r.Vpns, r.Places)
	}
	if r.UsbVm.Devices[0].Environment != "" || r.UsbVm.Devices[1].Environment != "islet-00000001" {
		t.Fatalf("devices: %v", r.UsbVm.Devices)
	}
	if len(r.FileSends) != 1 || len(r.IsletUpdateCandidates) != 1 || len(r.DeviceRules.Islets) != 1 || len(r.Archipelagos.Islets) != 1 || len(r.Archipelagos.Open) != 0 || r.Islet != "" {
		t.Fatalf("the rest: %v", r)
	}
	if len(vpn.Uses) != 2 || len(taps) != 3 {
		t.Fatal("the state below changed")
	}
}

// Several people: none until one is chosen, once; a ticket made in the start
// before, a little before, chooses them, and is used once.
func TestChooseAndTicket(t *testing.T) {
	dir := t.TempDir()
	path, next := filepath.Join(dir, "persons.json"), filepath.Join(dir, "persons.json.next")
	now := time.Unix(1_800_000_000, 0)
	boot := "boot-1"
	open := func() *persons {
		p, err := openPersonsWith(path, next, func() string { return boot }, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := open()
	first := p.Current()
	marie, err := p.Add("  Marie ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Add(""); err == nil {
		t.Fatal("person without name")
	}
	if _, err := p.Add("a\x00b"); err == nil {
		t.Fatal("name not printable")
	}
	if list := p.List(); len(list) != 2 || list[1].Name != "Marie" {
		t.Fatalf("list: %v", list)
	}
	if err := p.Rename(first, "Lucie"); err != nil || p.List()[0].Name != "Lucie" {
		t.Fatalf("rename: %v", err)
	}
	if err := p.Rename("unknown", "X"); err == nil {
		t.Fatal("unknown person renamed")
	}
	// Two people: no one until chosen.
	p = open()
	if p.Current() != "" {
		t.Fatal("chosen before « Qui êtes-vous ? »")
	}
	if err := p.Choose("unknown"); err == nil {
		t.Fatal("unknown person chosen")
	}
	if err := p.Choose(first); err != nil || p.Current() != first {
		t.Fatal(err)
	}
	if err := p.Choose(marie); err == nil {
		t.Fatal("another person chosen in the same start")
	}
	// « Commencer maintenant »: the next start is Marie's, once.
	if err := p.StartNext(marie); err != nil {
		t.Fatal(err)
	}
	if again := open(); again.Current() != "" {
		t.Fatal("ticket taken in the start it was made in")
	}
	if err := p.StartNext(marie); err != nil {
		t.Fatal(err)
	}
	boot, now = "boot-2", now.Add(2*time.Minute)
	if again := open(); again.Current() != marie || !again.fromTicket {
		t.Fatalf("ticket not taken: %q", again.Current())
	}
	if again := open(); again.Current() != "" {
		t.Fatal("ticket taken twice")
	}
	// Too late: the computer was turned off.
	boot = "boot-2"
	if err := p.StartNext(marie); err != nil {
		t.Fatal(err)
	}
	boot, now = "boot-3", now.Add(ticketLife+time.Minute)
	if again := open(); again.Current() != "" {
		t.Fatal("old ticket taken")
	}
}

// Adding a person is reserved, on our ISO only; she starts with no policy,
// never a copy of another's: that is a duplication.
func TestWithPersons(t *testing.T) {
	p, err := openPersons(filepath.Join(t.TempDir(), "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	first := p.Current()
	allowed := false
	call := withPersons(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, p,
		personsActions{iso: false, allowed: func() bool { return allowed }})
	add := &agentv1.Request{Action: agentv1.Action_ACTION_ADD_PERSON, PersonName: "Marie"}
	if r := call(context.Background(), add); r.Error != errReserved.Error() {
		t.Fatalf("added outside the administrator mode: %v", r)
	}
	allowed = true
	if r := call(context.Background(), add); r.Error != errOnePerson.Error() {
		t.Fatalf("added in an added session: %v", r)
	}
	rename := &agentv1.Request{Action: agentv1.Action_ACTION_RENAME_PERSON, PersonName: "Marie", PersonId: first}
	if r := call(context.Background(), rename); r.Error != errAccountName.Error() {
		t.Fatalf("renamed in an added session: %v", r)
	}
	call = withPersons(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, p,
		personsActions{iso: true, allowed: func() bool { return allowed }})
	copied := &agentv1.Request{Action: agentv1.Action_ACTION_ADD_PERSON, PersonName: "Marie", PersonId: first}
	if r := call(context.Background(), copied); r.Error != errPersonUnknown.Error() || r.PersonAdded != "" || len(p.List()) != 1 {
		t.Fatalf("added with the rules of another: %v", r)
	}
	r := call(context.Background(), add)
	if r.Error != "" || r.PersonAdded == "" || !p.Known(r.PersonAdded) {
		t.Fatalf("added: %v", r)
	}
}

func TestPersonsNew(t *testing.T) {
	p, err := openPersons(filepath.Join(t.TempDir(), "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.New() {
		t.Fatal("a computer just installed is not new")
	}
	if err := p.SetStart(&agentv1.StartChoice{}); err != nil {
		t.Fatal(err)
	}
	if !p.New() {
		t.Fatal("not new before the end of the first start")
	}
	if err := p.SetStart(&agentv1.StartChoice{Welcomed: true}); err != nil {
		t.Fatal(err)
	}
	if p.New() {
		t.Fatal("new after a first start")
	}
	if err := p.SetStart(&agentv1.StartChoice{}); err != nil || p.New() {
		t.Fatal("new again", err)
	}
	q, err := openPersons(filepath.Join(t.TempDir(), "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Add("Camille"); err != nil {
		t.Fatal(err)
	}
	if q.New() {
		t.Fatal("new with a person added")
	}
}

// In an added session, each account of the Linux has its own person, made
// at the first request of its Osixia Atoll session, found again by its
// number at every start of osixia-atoll-agent, and never told of the person
// of another account; the person of a file of before goes to the first
// account that asks alone.
func TestServeAccount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "persons.json")
	serve := func(uid int) *persons {
		t.Helper()
		p, err := openPersons(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ServeAccount(uid); err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.AccountPerson(); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A file of before: its person, bound to no account, goes to the first
	// account served.
	if err := os.WriteFile(path, []byte(`{"version":1,"people":[{"id":"aaaaaaaaaaaaaaaa","start":{"welcomed":true}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	first := serve(1000)
	if first.Current() != "aaaaaaaaaaaaaaaa" || !first.Start().Welcomed {
		t.Fatalf("person of before not kept: %q", first.Current())
	}
	// Another account: a person of her own, never the first.
	second := serve(1001)
	camille := second.Current()
	if !validPersonID(camille) || camille == "aaaaaaaaaaaaaaaa" || second.Start().Welcomed {
		t.Fatalf("second account given %q", camille)
	}
	if list := second.List(); len(list) != 1 || list[0].Id != camille {
		t.Fatalf("second account told of others: %v", list)
	}
	if err := second.Choose("aaaaaaaaaaaaaaaa"); err == nil || second.Current() != camille {
		t.Fatal("another person chosen in the session of an account")
	}
	// A start again of osixia-atoll-agent finds the same person.
	if again := serve(1000); again.Current() != "aaaaaaaaaaaaaaaa" {
		t.Fatalf("first account given %q", again.Current())
	}
	if again := serve(1001); again.Current() != camille {
		t.Fatalf("second account given %q", again.Current())
	}
	// What is the first person's stays hers: a third account gets neither.
	third := serve(1002)
	if c := third.Current(); c == camille || c == "aaaaaaaaaaaaaaaa" {
		t.Fatalf("third account given %q", c)
	}
	if all, err := openPersons(path); err != nil || len(all.List()) != 3 {
		t.Fatalf("people: %v", err)
	}
	// No ticket counts in an added session.
	next := path + ".next"
	ticketData := `{"person":"aaaaaaaaaaaaaaaa","boot":"before","at":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`
	if err := os.WriteFile(next, []byte(ticketData), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := openPersonsWith(path, next, func() string { return "now" }, time.Now)
	if err != nil || !p.fromTicket {
		t.Fatalf("ticket not read: %v", err)
	}
	if err := p.ServeAccount(1001); err != nil || p.Current() != camille || p.fromTicket {
		t.Fatalf("ticket counted in an added session: %q", p.Current())
	}
	// An invalid account serves no one.
	if err := p.ServeAccount(0); err == nil || p.Current() != "" || len(p.List()) != 0 {
		t.Fatal("person for no account")
	}
	if id, _, err := p.AccountPerson(); err == nil || id != "" || p.Current() != "" {
		t.Fatal("person made for no account")
	}
	// A file that gives an account twice, or an account with a number of
	// our ISO, is refused.
	for _, bad := range []string{
		`{"version":1,"people":[{"id":"a","linuxAccount":1000},{"id":"b","linuxAccount":1000}]}`,
		`{"version":1,"nextUID":30001,"people":[{"id":"a","uid":30000,"linuxAccount":1000}]}`,
		`{"version":1,"people":[{"id":"a","linuxAccount":-1}]}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := openPersons(path); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

// On our ISO, nothing changes: the person of the first start takes an
// account of the range of Atoll, and a person of an added session loses her
// account of the Linux there.
func TestServeAccountNotOnISO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persons.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"people":[{"id":"aaaaaaaaaaaaaaaa","linuxAccount":1000}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := openPersons(path)
	if err != nil || p.Current() != "aaaaaaaaaaaaaaaa" {
		t.Fatalf("person %q: %v", p.Current(), err)
	}
	if err := p.GiveAccounts(func(string, int) {}); err != nil {
		t.Fatal(err)
	}
	again, err := openPersons(path)
	if err != nil || again.Account("aaaaaaaaaaaaaaaa") != personUIDFirst || len(again.List()) != 1 {
		t.Fatalf("account on our ISO: %v", err)
	}
}

// A person made for a new account follows the rules of a first person: let
// in at once on a computer without code of the administrator, else only by
// it.
func TestServeAccountAdmission(t *testing.T) {
	dir := t.TempDir()
	p, err := openPersons(filepath.Join(dir, "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ServeAccount(1000); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.AccountPerson(); err != nil {
		t.Fatal(err)
	}
	protected := false
	a, err := openAdmissions(filepath.Join(dir, "admissions.json"), p.Current, func() bool { return protected }, func(string) error { return errAdmissionWrong })
	if err != nil {
		t.Fatal(err)
	}
	if a.Required() {
		t.Fatal("admission asked without code of the administrator")
	}
	if err := a.Admit(""); err != nil || !a.isAdmitted(p.Current()) {
		t.Fatalf("not let in: %v", err)
	}
	protected = true
	if err := p.ServeAccount(1001); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.AccountPerson(); err != nil {
		t.Fatal(err)
	}
	if !a.Required() {
		t.Fatal("new account let in without the code of the administrator")
	}
	if err := a.Admit("wrong"); err == nil || a.isAdmitted(p.Current()) {
		t.Fatal("new account let in by a wrong code")
	}
}

// An account on the screen whose Osixia Atoll session asks nothing has no
// person: none is made, nothing written, nothing served. Its first request
// makes it, once, even with several at once, before the request goes on;
// osixia-atoll-agent started again finds it. With no room left, the
// accounts that have one are still served, the others have none.
func TestAccountPersonAtFirstRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persons.json")
	open := func(uid int) *persons {
		t.Helper()
		p, err := openPersons(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ServeAccount(uid); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The first start of the agent makes the file of one person, bound to
	// no account: the first account that asks takes her.
	first := open(1000)
	if id, made, err := first.AccountPerson(); err != nil || !made || first.Current() != id {
		t.Fatalf("first account: %q %v %v", id, made, err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// On the screen, asking nothing: no person.
	p := open(1001)
	if p.Current() != "" || len(p.List()) != 0 {
		t.Fatalf("person before any request: %q", p.Current())
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("people written before any request")
	}
	// The first requests, at once: one person, made once, before each
	// goes on.
	var mu sync.Mutex
	made, seen := 0, map[string]bool{}
	call := withAccountPerson(func(context.Context, *agentv1.Request) *agentv1.Response {
		mu.Lock()
		defer mu.Unlock()
		if made != 1 {
			t.Error("request served before the person was made")
		}
		seen[p.Current()] = true
		return &agentv1.Response{}
	}, p, func(string) { mu.Lock(); made++; mu.Unlock() })
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}) })
	}
	wg.Wait()
	camille := p.Current()
	if made != 1 || len(seen) != 1 || !seen[camille] || !validPersonID(camille) {
		t.Fatalf("made %d times, seen %v", made, seen)
	}
	// Started again: found, not made.
	again := open(1001)
	if again.Current() != camille {
		t.Fatalf("not found again: %q", again.Current())
	}
	if _, made, err := again.AccountPerson(); err != nil || made {
		t.Fatalf("made again: %v %v", made, err)
	}
	// No room left: the accounts with a person keep her, a new one has
	// none.
	for uid := 1002; ; uid++ {
		q := open(uid)
		if _, _, err := q.AccountPerson(); err != nil {
			if !errors.Is(err, errPersonsFull) || q.Current() != "" || len(q.List()) != 0 {
				t.Fatalf("account %d: %v", uid, err)
			}
			break
		}
	}
	if full := open(1001); full.Current() != camille {
		t.Fatal("an account lost her person")
	} else if id, made, err := full.AccountPerson(); err != nil || made || id != camille {
		t.Fatalf("an account not served: %v", err)
	}
}

// Every person is added by insert: never an identifier of a person here,
// removed, invalid or twice in the same addition, never past maxPersons;
// nothing kept of an addition refused.
func TestPersonsInsert(t *testing.T) {
	p, err := openPersons(filepath.Join(t.TempDir(), "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	first := p.Current()
	gone, err := p.Add("Lucie")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.markRemoved(gone); err != nil {
		t.Fatal(err)
	}
	insert := func(ids ...string) error {
		var entries []*personEntry
		for _, id := range ids {
			entries = append(entries, &personEntry{ID: id})
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.insert(entries...)
	}
	for _, ids := range [][]string{{gone}, {first}, {"Not/valid"}, {"abc", "abc"}, {"abd", gone}} {
		if err := insert(ids...); !errors.Is(err, errPersonUnknown) {
			t.Fatalf("%v inserted: %v", ids, err)
		}
	}
	if len(p.List()) != 1 || p.Known("abd") {
		t.Fatalf("kept after a refusal: %v", p.List())
	}
	many := make([]string, maxPersons)
	for i := range many {
		many[i] = fmt.Sprintf("p%d", i)
	}
	if err := insert(many...); !errors.Is(err, errPersonsFull) {
		t.Fatalf("past the limit: %v", err)
	}
	if err := insert("abc", "abd"); err != nil || !p.Known("abc") || !p.Known("abd") {
		t.Fatalf("inserted: %v", err)
	}
}
