package main

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type fakeScreen struct {
	shown bool
	err   error
	pid   int32
}

func (f *fakeScreen) Shows(_ context.Context, pid int32, _ uint32) (bool, error) {
	f.pid = pid
	return f.shown, f.err
}

func TestWithScreen(t *testing.T) {
	called := false
	call := func(context.Context, *agentv1.Request) *agentv1.Response {
		called = true
		return &agentv1.Response{}
	}
	ctx := context.Background()
	peer := func(context.Context) (int32, bool) { return 42, true }
	none := func(context.Context) (int32, bool) { return 0, false }
	for name, s := range map[string]*fakeScreen{
		"in the background": {shown: false},
		"logind failing":    {shown: true, err: errors.New("bus lost")},
	} {
		called = false
		if r := withScreen(s, fixedAccount(1000), peer, call)(ctx, &agentv1.Request{}); r.Error != errNotOnScreen || called {
			t.Errorf("%s: served", name)
		}
	}
	called = false
	if r := withScreen(&fakeScreen{shown: true}, fixedAccount(1000), none, call)(ctx, &agentv1.Request{}); r.Error != errNotOnScreen || called {
		t.Error("a request without its process served")
	}
	s := &fakeScreen{shown: true}
	if r := withScreen(s, fixedAccount(1000), peer, call)(ctx, &agentv1.Request{}); r.Error != "" || !called || s.pid != 42 {
		t.Errorf("the session on the screen refused: %q, process %d", r.Error, s.pid)
	}
}

func fixedAccount(uid uint32) func() (uint32, bool) {
	return func() (uint32, bool) { return uid, true }
}

// No account bound yet, as on our ISO before the person is chosen: nothing
// is served.
func TestWithScreenUnbound(t *testing.T) {
	var account boundAccount
	call := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	peer := func(context.Context) (int32, bool) { return 42, true }
	if r := withScreen(&fakeScreen{shown: true}, account.uid32, peer, call)(context.Background(), &agentv1.Request{}); r.Error != errNotOnScreen {
		t.Fatal("served before the account is bound")
	}
	account.set(servedAccount{uid: 30000, gid: 30000})
	if r := withScreen(&fakeScreen{shown: true}, account.uid32, peer, call)(context.Background(), &agentv1.Request{}); r.Error != "" {
		t.Fatal("the account bound refused")
	}
}
