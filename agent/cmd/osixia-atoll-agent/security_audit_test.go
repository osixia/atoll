package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// journalLines gives the lines of the journal that start by kind, written
// while run runs, the repetitions of before and after set apart.
func journalLines(t *testing.T, kind string, run func()) []string {
	t.Helper()
	mdmjournal.FlushRepeated()
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	defer func() { log.SetOutput(writer); log.SetFlags(flags) }()
	run()
	mdmjournal.FlushRepeated()
	var lines []string
	for l := range strings.Lines(out.String()) {
		if strings.HasPrefix(l, kind+" ") {
			lines = append(lines, strings.TrimSuffix(l, "\n"))
		}
	}
	return lines
}

func wantLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Every try of the code of unlocking is written with its outcome, those
// refused by the wait grouped, never what was typed nor its length.
func TestVaultCodeAudit(t *testing.T) {
	v, now, _ := testVaults(t)
	ctx := t.Context()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	const typed = "Trompé 4271"
	got := journalLines(t, "vault-code", func() {
		for range vaultFreeTries {
			v.Open(ctx, typed)
		}
		for range 10 {
			if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultWait) {
				t.Fatal(err)
			}
		}
		*now = now.Add(vaultFirstWait)
		if err := v.Open(ctx, "right secret"); err != nil {
			t.Fatal(err)
		}
		if err := v.CheckUnlock(ctx, typed); !errors.Is(err, errVaultWrong) {
			t.Fatal(err)
		}
		if err := v.CheckUnlock(ctx, "right secret"); err != nil {
			t.Fatal(err)
		}
		if _, err := v.AuthorizeChange(ctx, typed); !errors.Is(err, errVaultWrong) {
			t.Fatal(err)
		}
	})
	var want []string
	for range vaultFreeTries {
		want = append(want, "vault-code session=p1 use=open by=code outcome=wrong")
	}
	want = append(want, "vault-code session=p1 use=open by=code outcome=wait",
		"vault-code session=p1 use=open by=code outcome=right",
		"vault-code session=p1 use=unlock by=code outcome=wrong",
		"vault-code session=p1 use=unlock by=code outcome=right",
		"vault-code session=p1 use=change by=code outcome=wrong",
		"vault-code session=p1 use=open by=code outcome=wait repeated=9")
	wantLines(t, got, want...)
}

func TestVaultRecoveryAudit(t *testing.T) {
	v, _, _ := testVaults(t)
	ctx := t.Context()
	code, err := v.RecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	got := journalLines(t, "vault-code", func() {
		if _, err := v.Recover(ctx, strings.Repeat("9", recoveryLength), "next secret", false); err == nil {
			t.Fatal("wrong recovery code taken")
		}
		if _, err := v.Recover(ctx, code, "next secret", false); err != nil {
			t.Fatal(err)
		}
	})
	wantLines(t, got, "vault-code session=p1 use=recover by=recovery outcome=wrong",
		"vault-code session=p1 use=recover by=recovery outcome=right")
}

func TestCodeOutcome(t *testing.T) {
	for want, err := range map[string]error{
		"right": nil, "wrong": errVaultWrong, "wait": errVaultWait, "tpm-wait": errVaultTPMWait,
		"unknown": unanswered{errVaultFailed}, "not-checked": errVaultBusy,
	} {
		if got := codeOutcome(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
	if got := codeOutcome(context.DeadlineExceeded); got != "unknown" {
		t.Error(got)
	}
	// A person out of the pattern is left out.
	wantLines(t, journalLines(t, "vault-code", func() { auditCode("vault-code", "p1\nx", " use=open", errVaultWrong) }), "vault-code use=open outcome=wrong")
}

func TestActivationCodeAudit(t *testing.T) {
	a, _, _ := testAdmissions(t)
	code, err := a.NewCodeFor("p1")
	if err != nil {
		t.Fatal(err)
	}
	got := journalLines(t, "activation-code", func() {
		a.Admit(strings.Repeat("6", recoveryLength))
		if err := a.Admit(code); err != nil {
			t.Fatal(err)
		}
	})
	wantLines(t, got, "activation-code session=p1 outcome=wrong", "activation-code session=p1 outcome=right")
}

// What an islet answered or the interface named never enters the line.
func TestUpdateAudit(t *testing.T) {
	r := &agentv1.GuestUpdate{Destination: "travail"}
	got := journalLines(t, "update-failed", func() {
		auditGuestUpdate("install", r, nil)
		auditGuestUpdate("install", r, agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "x"))
		auditGuestUpdate("prepare", r, agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_CATALOGUE_MISSING, "x"))
		auditGuestUpdate("prepare", r, errGuestTried)
		auditGuestUpdate("install", r, errGuestRefused)
		auditGuestUpdate("install", nil, errors.New("/secret/path"))
		auditIsletUpdate("islet", "switch", "a\nupdate-failed what=system", errors.New("https://example.org/?jeton=essai"))
		auditIsletUpdate("islet", "prepare", "travail", errIsletRunning)
		auditSystemUpdate("trial", "2.1", "not-started")
		auditSystemUpdate("trial", "../x y", "not-started")
	})
	wantLines(t, got,
		"update-failed what=guest-service step=install islet=travail reason=refused",
		"update-failed what=guest-service step=install reason=failed",
		"update-failed what=islet step=switch reason=failed",
		"update-failed what=islet step=prepare islet=travail reason=running",
		"update-failed what=system step=trial version=2.1 reason=not-started",
		"update-failed what=system step=trial reason=not-started")
}

// A preparation of the system begun that fails is written; one refused
// before it began is not.
func TestSystemPreparationAudit(t *testing.T) {
	snapshot := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	battery := false
	call := (&systemOperations{}).wrap(t.Context(), snapshot, true, func() bool { return true }, nil, func() []string { return nil }, func() bool { return battery },
		func() policy.Computer { return policy.Computer{} }, func() policy.Policy { return policy.Policy{} })
	prepare := &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE, SystemUpdateVersion: "2.1"}
	got := journalLines(t, "update-failed", func() {
		battery = true
		call(t.Context(), prepare)
		battery = false
		// No installed system of ours here: its origin is not verified.
		if r := call(t.Context(), prepare); r.Error == "" {
			t.Fatal("prepared")
		}
	})
	wantLines(t, got, "update-failed what=system step=prepare version=2.1 reason=origin")
}

// The refusals of an islet update asked by the interface are written, the
// name it gives not breaking the line.
func TestIsletUpdateRefusedAudit(t *testing.T) {
	s, _, _ := testIslets(t, true)
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json")), now: time.Now}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	got := journalLines(t, "update-failed", func() {
		for _, id := range []string{"inconnu", "x\nupdate-failed what=system"} {
			if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: id}); r.Error == "" {
				t.Fatal("taken")
			}
		}
		call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_COMMIT_ISLET_UPDATE, Environment: "inconnu"})
	})
	wantLines(t, got, "update-failed what=islet step=prepare islet=inconnu reason=failed",
		"update-failed what=islet step=prepare reason=failed",
		"update-failed what=islet step=commit islet=inconnu reason=failed")
}
