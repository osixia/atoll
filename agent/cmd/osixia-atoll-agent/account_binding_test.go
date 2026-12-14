package main

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The account of the person chosen is bound before the choice, once: an
// unknown person or an account not ready binds nothing, another person
// after is refused.
func TestAccountBindingChoose(t *testing.T) {
	binds := 0
	b := &accountBinding{
		bind: func(servedAccount) error { binds++; return nil },
		lookup: func(id string) (servedAccount, error) {
			switch id {
			case "anne":
				return servedAccount{uid: 30000, gid: 30000, name: "osixia-atoll-anne"}, nil
			case "paul":
				return servedAccount{uid: 30001, gid: 30001, name: "osixia-atoll-paul"}, nil
			case "lea":
				return servedAccount{}, errors.New("not published")
			}
			return servedAccount{}, errPersonUnknown
		},
	}
	reached := 0
	call := b.choose(b.serve(func(context.Context, *agentv1.Request) *agentv1.Response {
		if _, bound := b.account.get(); !bound {
			t.Error("the choice served before the account is bound")
		}
		reached++
		return &agentv1.Response{}
	}))
	ctx := context.Background()
	choose := func(id string) *agentv1.Response {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHOOSE_PERSON, PersonId: id})
	}
	if r := choose("nobody"); r.Error != errPersonUnknown.Error() || reached != 0 {
		t.Fatalf("unknown person: %q", r.Error)
	}
	if r := choose("lea"); r.Error != errAccountNotReady || reached != 0 {
		t.Fatalf("account not ready: %q", r.Error)
	}
	if r := choose("anne"); r.Error != "" || reached != 1 || binds != 1 {
		t.Fatalf("anne: %q", r.Error)
	}
	if uid, ok := b.account.uid32(); !ok || uid != 30000 {
		t.Fatalf("account bound %d", uid)
	}
	// Choose refuses a second person itself; the binding stays.
	if r := choose("paul"); r.Error != "" || binds != 1 {
		t.Fatalf("paul bound: %q", r.Error)
	}
	if err := b.bindTo(servedAccount{uid: 30001, gid: 30001, name: "osixia-atoll-paul"}); !errors.Is(err, errAccountBound) {
		t.Fatalf("another account bound: %v", err)
	}
	if err := b.bindTo(servedAccount{uid: 30000, gid: 30000, name: "osixia-atoll-anne"}); err != nil || binds != 1 {
		t.Fatalf("the same account again: %v", err)
	}
}

// A binding that fails leaves no account.
func TestAccountBindingFailure(t *testing.T) {
	b := &accountBinding{bind: func(servedAccount) error { return errors.New("chown") }}
	if err := b.bindTo(servedAccount{uid: 30000, gid: 30000}); err == nil {
		t.Fatal("bound")
	}
	if _, ok := b.account.get(); ok {
		t.Fatal("an account bound after a failure")
	}
}

// Only the accounts published in this start are bound.
func TestPersonAccountsLookup(t *testing.T) {
	people := &persons{f: personsFile{People: []*personEntry{{ID: "anne", UID: 30000}, {ID: "paul"}}}}
	var accounts personAccounts
	if _, err := accounts.lookup(people, "anne"); err == nil {
		t.Fatal("an account not published bound")
	}
	accounts.published(30000)
	a, err := accounts.lookup(people, "anne")
	if err != nil || a.uid != 30000 || a.gid != 30000 || a.name != "osixia-atoll-anne" {
		t.Fatalf("anne: %+v %v", a, err)
	}
	if _, err := accounts.lookup(people, "paul"); !errors.Is(err, errPersonUnknown) {
		t.Fatalf("a person without account: %v", err)
	}
}
