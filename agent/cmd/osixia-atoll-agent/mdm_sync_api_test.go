package main

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type fakeMDMSync struct {
	status mdmSyncStatus
	asked  int
}

func (f *fakeMDMSync) Status() mdmSyncStatus { return f.status }
func (f *fakeMDMSync) Sync()                 { f.asked++; f.status.Running = true }
func (f *fakeMDMSync) Changed(func())        {}

func TestMDMSync(t *testing.T) {
	const sync, snapshot = agentv1.Action_ACTION_SYNCHRONIZE_MDM, agentv1.Action_ACTION_SNAPSHOT
	last := time.Unix(1_800_000_000, 0)
	open := true
	var passed []agentv1.Action
	ask := func(s mdmSyncer, action agentv1.Action) *agentv1.Response {
		call := withMDMSync(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
			passed = append(passed, r.Action)
			return &agentv1.Response{}
		}, s, func() bool { return open })
		return call(context.Background(), &agentv1.Request{Action: action})
	}

	// Without a client or without an MDM: nothing said, nothing asked.
	unmanaged := &fakeMDMSync{}
	for _, s := range []mdmSyncer{nil, unmanaged} {
		if r := ask(s, snapshot); r.MdmLink != nil || r.Error != "" {
			t.Fatalf("without an MDM: %v", r)
		}
		if r := ask(s, sync); r.MdmLink != nil || r.Error != errNoMDM.Error() {
			t.Fatalf("asked without an MDM: %v", r)
		}
	}
	if unmanaged.asked != 0 {
		t.Fatal("exchange asked without an MDM")
	}

	f := &fakeMDMSync{status: mdmSyncStatus{Managed: true}}
	if l := ask(f, snapshot).MdmLink; l == nil || l.LastExchangeUnix != 0 || l.Running {
		t.Fatalf("no exchange yet: %v", l)
	}
	f.status.Last = last
	if r := ask(f, sync); r.Error != "" || f.asked != 1 || !r.MdmLink.Running || r.MdmLink.LastExchangeUnix != last.Unix() {
		t.Fatalf("asked: %v, %d", r, f.asked)
	}
	// Its space closed, nothing of the link is told.
	open = false
	if r := ask(f, snapshot); r.MdmLink != nil {
		t.Fatalf("space closed: %v", r)
	}
	// No other layer sees the request.
	for _, a := range passed {
		if a != snapshot {
			t.Fatalf("passed %v", a)
		}
	}
}

func TestMDMSyncProblems(t *testing.T) {
	seen := map[agentv1.MdmLinkProblem]bool{}
	for p := mdmSyncNone; p <= mdmSyncVersion; p++ {
		got := mdmLink(mdmSyncStatus{Managed: true, Problem: p}).Problem
		if seen[got] || (got == 0) != (p == mdmSyncNone) {
			t.Errorf("%d told as %v", p, got)
		}
		seen[got] = true
	}
	if len(seen) != len(agentv1.MdmLinkProblem_name) {
		t.Errorf("%d problems told of %d", len(seen), len(agentv1.MdmLinkProblem_name))
	}
	if got := mdmLink(mdmSyncStatus{Managed: true, Problem: 99}).Problem; got != agentv1.MdmLinkProblem_MDM_LINK_PROBLEM_SERVER {
		t.Errorf("unknown problem told as %v", got)
	}
}

// « Synchroniser maintenant » only with a space open and the computer
// unlocked (ARCHITECTURE.md 7.3, « Quand »).
func TestMDMSyncLocked(t *testing.T) {
	const sync = agentv1.Action_ACTION_SYNCHRONIZE_MDM
	f := &fakeMDMSync{status: mdmSyncStatus{Managed: true}}
	locked, unadmitted := true, false
	call := withVaultLock(withMDMSync(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, f, func() bool { return !locked }),
		func() bool { return locked }, func() bool { return unadmitted })
	ask := func() string { return call(context.Background(), &agentv1.Request{Action: sync}).Error }
	if got := ask(); got != errVaultLocked.Error() || f.asked != 0 {
		t.Fatalf("closed: %q, %d", got, f.asked)
	}
	locked, unadmitted = false, true
	if got := ask(); got != errAdmissionCode.Error() || f.asked != 0 {
		t.Fatalf("not admitted: %q, %d", got, f.asked)
	}
	unadmitted = false
	if got := ask(); got != "" || f.asked != 1 {
		t.Fatalf("open: %q, %d", got, f.asked)
	}
	if !stationWorkAction(sync) || reserved(&agentv1.Request{Action: sync}) {
		t.Fatal("refused once the lock begins, and open to the person")
	}
}
