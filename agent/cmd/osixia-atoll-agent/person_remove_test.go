package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/retained"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func deletionComputer(t *testing.T) (*personDeletion, string, *bool, *int) {
	t.Helper()
	tr, _ := duplicateComputer(t)
	id, err := tr.people.Add("Bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.admitted.Grant(tr.people.Current()); err != nil {
		t.Fatal(err)
	}
	if err := tr.admitted.SetActivation(id, strings.Repeat("A", recoveryLength)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.store.Set(id, policy.Policy{Welcome: &policy.Setting[bool]{Value: true, Imposed: true}}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tr.vaults = newVaults(os.Getuid(), tr.people.Current, testCodes)
	tr.vaults.keys = openKeys(filepath.Join(dir, "keys.json"))
	tr.vaults.keys.f.People = map[string]keyEntry{id: {Key: &keyCredential{Credential: []byte("id"), Salt: make([]byte, 32)}}, tr.people.Current(): {Key: &keyCredential{Credential: []byte("other"), Salt: make([]byte, 32)}}}
	tr.vaults.pins = openPins(filepath.Join(dir, "pins.json"), nil)
	tr.vaults.pins.f.People = map[string]pinEntry{id: {Key: &sealedKey{Public: []byte("public"), Private: []byte("private")}}}
	failed := false
	calls := 0
	tr.vaults.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		calls++
		if r.Operation != vaultv1.Operation_OPERATION_ERASE_PERSON || r.Person != id || r.Uid != uint32(os.Getuid()) {
			t.Fatalf("wrong deletion subject: %v", r.Operation)
		}
		if failed {
			return nil, errors.New("service unavailable")
		}
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
	}
	devices := retained.Open(filepath.Join(dir, "retained.json"))
	for _, person := range []string{id, tr.people.Current()} {
		if err := devices.Retain(retained.USB, "1234:abcd:keyboard", "Clavier", true, person); err != nil {
			t.Fatal(err)
		}
	}
	return &personDeletion{transfers: tr, retained: devices}, id, &failed, &calls
}

func TestRemovePersonKeepsOthersAndRevokesAllAccess(t *testing.T) {
	d, id, _, calls := deletionComputer(t)
	tr := d.transfers
	me := tr.people.Current()
	if err := d.Remove(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || tr.people.Known(id) || !tr.people.WasRemoved(id) || tr.people.Current() != me || !tr.people.Known(me) {
		t.Fatal("wrong identity removed")
	}
	if tr.admitted.isAdmitted(id) || tr.admitted.f.People[id] != nil {
		t.Fatal("activation not revoked")
	}
	if !tr.admitted.isAdmitted(me) || !tr.vaults.keys.Has(me) || len(d.retained.Of(me)) != 1 {
		t.Fatal("other person changed")
	}
	if tr.vaults.keys.Has(id) || tr.vaults.pins.Has(id) || len(d.retained.Of(id)) != 0 {
		t.Fatal("credentials retained")
	}
	if p := tr.store.Effective(id); p.Welcome != nil {
		t.Fatal("policy retained")
	}
	if len(tr.people.pendingRemovals()) != 0 {
		t.Fatal("cleanup unfinished")
	}
	if err := tr.people.restoreImportedPerson(id, "Bob"); !errors.Is(err, errPersonUnknown) {
		t.Fatal("deleted identity resurrected", err)
	}
	if err := tr.people.Choose(id); err == nil {
		t.Fatal("deleted identity selectable")
	}
}

func TestRemovePersonResumesAfterRestart(t *testing.T) {
	d, id, failed, _ := deletionComputer(t)
	*failed = true
	if err := d.Remove(context.Background(), id); err == nil {
		t.Fatal("failure hidden")
	}
	if d.transfers.people.Known(id) || !d.transfers.people.WasRemoved(id) || d.transfers.vaults.keys.Has(id) {
		t.Fatal("failed cleanup left access")
	}
	p, err := openPersons(d.transfers.people.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.pendingRemovals()) != 1 {
		t.Fatal("cleanup not durable")
	}
	d.transfers.people = p
	*failed = false
	if err := d.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(p.pendingRemovals()) != 0 || !p.WasRemoved(id) {
		t.Fatal("cleanup not completed")
	}
	if err := d.Resume(context.Background()); err != nil {
		t.Fatal("second restart", err)
	}
}

func TestRemovePersonRestrictions(t *testing.T) {
	d, id, _, calls := deletionComputer(t)
	for _, target := range []string{d.transfers.people.Current(), "../other", "unknown"} {
		if err := d.Remove(context.Background(), target); err == nil {
			t.Fatal("accepted", target)
		}
	}
	if *calls != 0 || !d.transfers.people.Known(id) {
		t.Fatal("refusal modified state")
	}
	for _, allowed := range []bool{false, true} {
		called := false
		handler := withPersons(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, d.transfers.people, personsActions{
			iso: true, allowed: func() bool { return allowed }, remove: func(context.Context, string) error { called = true; return nil },
		})
		response := handler(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_PERSON, PersonId: id})
		if called != allowed || (response.Error != "") == allowed {
			t.Fatalf("admin guard: %v", response.Error)
		}
	}
}

// addedSession makes the computer of deletionComputer that of a session
// added to a Linux: the person open of the account 1000, served, Bob of the
// account 1001.
func addedSession(t *testing.T, d *personDeletion, bob string) {
	t.Helper()
	p := d.transfers.people
	p.find(p.Current()).LinuxAccount = 1000
	p.find(bob).LinuxAccount = 1001
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
	if err := p.ServeAccount(1000); err != nil {
		t.Fatal(err)
	}
	d.transfers.iso = false
}

// In an added session, the administrator removes by the administrator
// code the person of another account of the Linux, her space in clear
// under her account; never the person of the session, never without the
// code; the account stays, the Linux's (ARCHITECTURE.md 6.2).
func TestRemovePersonOfAnotherAccount(t *testing.T) {
	d, id, _, _ := deletionComputer(t)
	addedSession(t, d, id)
	tr := d.transfers
	me := tr.people.Current()
	var erased []uint32
	failed := true
	tr.vaults.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation != vaultv1.Operation_OPERATION_ERASE_PERSON || r.Person != id {
			t.Fatalf("wrong operation: %v %s", r.Operation, r.Person)
		}
		erased = append(erased, r.Uid)
		if failed {
			return nil, errors.New("service unavailable")
		}
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
	}
	byCode, allowed := false, true
	removed := 0
	handler := withPersons(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, tr.people, personsActions{
		allowed: func() bool { return allowed }, byCode: func() bool { return byCode },
		remove: func(ctx context.Context, person string) error { removed++; return d.Remove(ctx, person) },
	})
	remove := func(person string) string {
		return handler(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_PERSON, PersonId: person}).Error
	}
	if e := remove(id); e != errAdminCode.Error() {
		t.Fatalf("removed without the administrator code: %q", e)
	}
	byCode = true
	if e := remove(me); e != errAccountPerson.Error() {
		t.Fatalf("person of the session removed: %q", e)
	}
	if removed != 0 || !tr.people.Known(id) || !tr.people.Known(me) {
		t.Fatal("refusal modified state")
	}
	// Interrupted, the cleaning resumes at the next start, under her
	// account.
	if e := remove(id); e == "" {
		t.Fatal("failure hidden")
	}
	if tr.people.Known(id) || tr.vaults.keys.Has(id) {
		t.Fatal("removed person still listed")
	}
	p, err := openPersons(tr.people.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ServeAccount(1000); err != nil || p.Current() != me {
		t.Fatal("served account lost", err)
	}
	tr.people, failed = p, false
	if err := d.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(erased) != 2 || erased[0] != 1001 || erased[1] != 1001 {
		t.Fatalf("space in clear of another account: %v", erased)
	}
	if len(p.pendingRemovals()) != 0 || !p.WasRemoved(id) || len(p.f.RemovedLinuxAccounts) != 0 || len(p.f.RemovedAccounts) != 0 {
		t.Fatal("cleanup not completed")
	}
	if !tr.admitted.isAdmitted(me) || !tr.vaults.keys.Has(me) || len(d.retained.Of(me)) != 1 || len(d.retained.Of(id)) != 0 {
		t.Fatal("person of the session changed, or the other kept")
	}
	// The account comes back: a person of her own again, never the one
	// removed.
	q, err := openPersons(p.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.ServeAccount(1001); err != nil {
		t.Fatal(err)
	}
	again, made, err := q.AccountPerson()
	if err != nil || !made || again == id {
		t.Fatalf("account back: %q %v %v", again, made, err)
	}
}

// On our ISO, the person removed is erased under her own account, which
// the agent serves no more: the one bound is another person's, or none yet
// at a start before the choice (ARCHITECTURE.md 2.1).
func TestRemovePersonOnISOUnderHerAccount(t *testing.T) {
	d, id, _, _ := deletionComputer(t)
	tr := d.transfers
	tr.iso = true
	p := tr.people
	p.find(p.Current()).UID, p.find(id).UID, p.f.NextUID = personUIDFirst, personUIDFirst+1, personUIDFirst+2
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
	tr.vaults.uid = 0
	former := isletIdentityDir
	isletIdentityDir = filepath.Join(t.TempDir(), "userdb")
	t.Cleanup(func() { isletIdentityDir = former })
	var calls []string
	tr.vaults.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Person != id || r.Uid != personUIDFirst+1 {
			t.Fatalf("%v of %s under %d", r.Operation, r.Person, r.Uid)
		}
		calls = append(calls, r.Operation.String())
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
	}
	if err := d.Remove(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0] != "OPERATION_ERASE_PERSON" || calls[1] != "OPERATION_REMOVE_ACCOUNT_DIRECTORY" {
		t.Fatalf("calls: %v", calls)
	}
	if len(p.pendingRemovals()) != 0 || !p.WasRemoved(id) || len(p.f.RemovedAccounts) != 0 {
		t.Fatal("cleanup not completed")
	}
}

// In an added session, each account sees its own person alone; the
// administrator mode opened by the administrator code sees those of every
// account, each of another account named by her account or said gone. On
// our ISO, the list is the same either way.
func TestListAllInAddedSession(t *testing.T) {
	d, id, _, _ := deletionComputer(t)
	p := d.transfers.people
	me := p.Current()
	if all, own := p.ListAll(), p.List(); len(all) != 2 || len(own) != 2 {
		t.Fatalf("our ISO: %v %v", all, own)
	}
	addedSession(t, d, id)
	asked := 0
	gone := false
	p.lookup = func(uid int) (string, bool) {
		asked++
		if uid != 1001 {
			t.Fatalf("asked the account %d", uid)
		}
		if gone {
			return "", true
		}
		return "Bob Martin", false
	}
	byCode := false
	handler := withPerson(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, p, d.transfers.admitted, func() bool { return byCode })
	list := handler(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).Persons
	if len(list) != 1 || list[0].Id != me || asked != 0 {
		t.Fatalf("another account told: %v", list)
	}
	byCode = true
	list = handler(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).Persons
	if len(list) != 2 || list[0].Id != me || list[0].AccountName != "" || list[1].Id != id || list[1].AccountName != "Bob Martin" || list[1].AccountGone {
		t.Fatalf("administrator list: %v", list)
	}
	// Asked once a minute at most.
	gone = true
	_ = p.ListAll()
	if asked != 1 {
		t.Fatalf("asked %d times", asked)
	}
	p.now = func() time.Time { return time.Now().Add(2 * accountNameLife) }
	if list := p.ListAll(); list[1].AccountName != "" || !list[1].AccountGone {
		t.Fatalf("account gone not said: %v", list)
	}
}

// The list of people says who has data from another computer waiting,
// whatever wraps the call inside.
func TestPersonsImportPending(t *testing.T) {
	d, id, _, _ := deletionComputer(t)
	p, a := d.transfers.people, d.transfers.admitted
	a.pendingExists = func(person string) bool { return person == id }
	inner := withAdmissions(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, a, func() bool { return false }, func() {})
	list := withPerson(inner, p, a, nil)(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).Persons
	if len(list) != 2 {
		t.Fatalf("people: %v", list)
	}
	for _, e := range list {
		if e.ImportPending != (e.Id == id) {
			t.Fatalf("pending of %s: %v", e.Id, e.ImportPending)
		}
	}
}

// The Linux tells the name of an account it has, and that it has no
// longer one.
func TestAccountOf(t *testing.T) {
	if name, gone := accountOf(os.Getuid()); name == "" || gone {
		t.Fatalf("own account: %q %v", name, gone)
	}
	if name, gone := accountOf(1<<31 - 3); name != "" || !gone {
		t.Fatalf("no account: %q %v", name, gone)
	}
}
