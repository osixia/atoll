package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/mdmexchange"
)

// refusingFiles keeps nothing: its space is suspended.
type refusingFiles struct{ memFiles }

func (refusingFiles) Write(string, []byte) error { return personaldir.ErrPaused }

func newTestAssistance() (*assistance, *int) {
	told := new(int)
	a := newAssistance(func() string { return "Portable de Lucie" }, func() { *told++ })
	a.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	return a, told
}

func TestAssistance(t *testing.T) {
	a, told := newTestAssistance()
	if err := a.ask("Bonjour"); !errors.Is(err, personaldir.ErrClosed) || a.assistanceToSend() != nil || a.state() != nil {
		t.Fatalf("no space open: %v", err)
	}
	files := memFiles{}
	a.reload(files)
	if err := a.ask(strings.Repeat("é", mdmexchange.MaxAssistanceText+1)); err != errAssistanceLong || len(files) != 0 {
		t.Fatalf("too long: %v", err)
	}
	if err := a.ask(" L’écran\r\nreste noir\x1b "); err != nil {
		t.Fatal(err)
	}
	sent := a.assistanceToSend()
	if mdmexchange.CheckAssistance(sent) != nil || sent.Text != "L’écran\nreste noir" || sent.ComputerName != "Portable de Lucie" {
		t.Fatalf("sent %v", sent)
	}
	if s := a.state(); !s.Waiting || s.ReceivedUnix != 0 {
		t.Fatalf("waiting: %v", s)
	}
	// One at a time, the first kept; the same given again, even once
	// osixia-atoll-agent started again.
	if err := a.ask("Autre"); err != errAssistanceWaiting {
		t.Fatalf("another: %v", err)
	}
	a, told = newTestAssistance()
	a.reload(files)
	if again := a.assistanceToSend(); !bytes.Equal(again.GetId(), sent.Id) || again.Text != sent.Text {
		t.Fatalf("again %v", again)
	}
	// The space of someone else: nothing of it.
	a.reload(memFiles{})
	if a.assistanceToSend() != nil || a.state() != nil {
		t.Fatal("told in another space")
	}
	if done, err := a.confirmAssistance(sent.Id); done || err != nil {
		t.Fatalf("confirmed in another space: %v, %v", done, err)
	}

	// Confirmed while the space is suspended: sent again.
	a.reload(refusingFiles{files})
	if done, err := a.confirmAssistance(sent.Id); done || err == nil || a.assistanceToSend() == nil {
		t.Fatalf("suspended: %v, %v", done, err)
	}
	a.reload(files)
	for _, id := range [][]byte{nil, make([]byte, mdmexchange.AssistanceID)} {
		if done, err := a.confirmAssistance(id); done || err != nil || a.assistanceToSend() == nil {
			t.Fatalf("%x: %v, %v", id, done, err)
		}
	}
	if *told != 0 {
		t.Fatal("told without a change")
	}
	if done, err := a.confirmAssistance(sent.Id); !done || err != nil || *told != 1 {
		t.Fatalf("confirmed: %v, %v, told %d", done, err, *told)
	}
	// What she wrote is gone; when it was received stays.
	if a.assistanceToSend() != nil || bytes.Contains(files[assistanceFile], []byte("noir")) {
		t.Fatal("kept once received")
	}
	a.reload(files)
	if s := a.state(); s.Waiting || s.ReceivedUnix != 1_800_000_000 {
		t.Fatalf("received: %v", s)
	}
	if done, _ := a.confirmAssistance(sent.Id); done {
		t.Fatal("confirmed twice")
	}

	// Another, without a word: another identifier.
	if err := a.ask(""); err != nil {
		t.Fatal(err)
	}
	if next := a.assistanceToSend(); next == nil || next.Text != "" || bytes.Equal(next.Id, sent.Id) {
		t.Fatalf("next %v", next)
	}
	// Not valid in the folder: none, and she can ask again.
	for _, data := range [][]byte{{0xff}, {0x0a, 1, 1}} {
		files[assistanceFile] = data
		if a.reload(files); a.state() != nil {
			t.Fatalf("%x read", data)
		}
	}
	if err := a.ask("x"); err != nil {
		t.Fatal(err)
	}
}

// Asked by the person with an MDM, her space open and the computer unlocked
// alone, without an administrator code; an exchange follows.
func TestAssistanceAsked(t *testing.T) {
	const ask = agentv1.Action_ACTION_ASK_ASSISTANCE
	a, _ := newTestAssistance()
	a.reload(memFiles{})
	f := &fakeMDMSync{}
	locked := false
	call := func(s mdmSyncer, action agentv1.Action) *agentv1.Response {
		inner := func(_ context.Context, r *agentv1.Request) *agentv1.Response {
			if r.Action != agentv1.Action_ACTION_SNAPSHOT || r.AssistanceText != "" {
				t.Errorf("passed %v", r)
			}
			return &agentv1.Response{}
		}
		return withVaultLock(withAssistance(inner, a, s, func() bool { return !locked }), func() bool { return locked }, func() bool { return false })(
			context.Background(), &agentv1.Request{Action: action, AssistanceText: map[bool]string{true: "Bonjour"}[action == ask]})
	}
	for _, s := range []mdmSyncer{nil, f} {
		if r := call(s, ask); r.Error != errNoMDM.Error() || r.Assistance != nil || a.assistanceToSend() != nil {
			t.Fatalf("without an MDM: %v", r)
		}
	}
	f.status.Managed, locked = true, true
	if r := call(f, ask); r.Error != errVaultLocked.Error() || r.Assistance != nil || a.assistanceToSend() != nil {
		t.Fatalf("locked: %v", r)
	}
	locked = false
	if r := call(f, ask); r.Error != "" || !r.Assistance.GetWaiting() || f.asked != 1 {
		t.Fatalf("asked: %v, %d exchanges", r, f.asked)
	}
	if r := call(f, ask); r.Error != errAssistanceWaiting.Error() || !r.Assistance.GetWaiting() || f.asked != 1 {
		t.Fatalf("again: %v, %d exchanges", r, f.asked)
	}
	locked = true
	if r := call(f, agentv1.Action_ACTION_SNAPSHOT); r.Assistance != nil {
		t.Fatalf("told once locked: %v", r)
	}
	if !stationWorkAction(ask) || reserved(&agentv1.Request{Action: ask}) {
		t.Fatal("refused once the lock begins, and open to the person")
	}
}
