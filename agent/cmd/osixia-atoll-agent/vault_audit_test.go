package main

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The vault made, then each closing with its cause, once; the state read
// again adds nothing.
func TestVaultClosingAudit(t *testing.T) {
	v, _, _ := testVaults(t)
	v.marks = &vaultMarks{dir: filepath.Join(t.TempDir(), "vault-open")}
	ctx := t.Context()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	got := journalLines(t, "vault-created", func() {
		if err := v.Create(ctx, "right secret", false); err != nil {
			t.Fatal(err)
		}
	})
	wantLines(t, got, "vault-created session=p1")
	for _, why := range []closeReason{closeAsked, closeSessionEnd, closeBattery} {
		got := journalLines(t, "vault-closed", func() {
			if err := v.closeFor(ctx, why); err != nil {
				t.Fatal(err)
			}
			v.Forget()
			v.State(ctx)
			if err := v.Open(ctx, "right secret"); err != nil {
				t.Fatal(err)
			}
			v.State(ctx)
		})
		wantLines(t, got, "vault-closed session=p1 reason="+string(why))
	}
}

// A vault open at a power cut is found closed at the next start: said once,
// its cause unknown, before it opens again. osixia-atoll-agent started again
// alone, the vault still open, says nothing.
func TestVaultClosingNobodyWrote(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault-open")
	open := true
	start := func() *vaults {
		v := newVaults(1000, func() string { return "p1" }, testCodes)
		v.marks = &vaultMarks{dir: dir}
		v.call = func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE, Exists: true, Open: open}, nil
		}
		return v
	}
	start().State(t.Context())
	wantLines(t, journalLines(t, "vault-closed", func() { start().State(t.Context()) }))
	open = false
	got := journalLines(t, "vault-closed", func() { start().State(t.Context()); start().State(t.Context()) })
	wantLines(t, got, "vault-closed session=p1 reason=unknown")
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("marks left: %v", left)
	}
}

// The turning off closes the vault for its cause, suspended included.
func TestShutdownClosingAudit(t *testing.T) {
	for _, suspended := range []bool{false, true} {
		v, _ := createdVault(t)
		v.marks = &vaultMarks{dir: filepath.Join(t.TempDir(), "vault-open")}
		v.suspendOn = true
		withSuspension(v)
		v.Forget()
		v.State(t.Context())
		if suspended {
			if err := v.Suspend(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		stopped := make(chan os.Signal, 1)
		stopped <- syscall.SIGTERM
		got := journalLines(t, "vault-closed", func() {
			closeVaultAtShutdown(stopped, v, closeLockDelay, func(context.Context) error { return nil })
		})
		wantLines(t, got, "vault-closed session=p1 reason=lock-delay")
	}
}

// Why the computer turns off: a critical battery takes over.
func TestTurnOffReason(t *testing.T) {
	quiet := func() *unattendedOff {
		done := func() error { return nil }
		return &unattendedOff{suspended: func(context.Context) bool { return true }, cut: func(context.Context) error { return nil }, powerOff: done, reboot: done,
			times: func(context.Context, time.Duration) (map[string]time.Duration, time.Duration) { return nil, time.Hour },
			after: func(time.Duration, func()) stopper { return time.NewTimer(time.Hour) }}
	}
	o := quiet()
	if o.reason() != closeShutdown {
		t.Fatal(o.reason())
	}
	o.follow(t.Context(), &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_OFF, Revision: 1})
	if o.reason() != closeLockDelay {
		t.Fatal(o.reason())
	}
	o.battery(t.Context())
	if o.reason() != closeBattery {
		t.Fatal(o.reason())
	}
	o = quiet()
	o.sessionEnded(t.Context())
	if o.reason() != closeSessionEnd {
		t.Fatal(o.reason())
	}
}

// Every word the agent writes is of the lists the MDM is given.
func TestAuditWordsGiven(t *testing.T) {
	for _, why := range []closeReason{closeAsked, closeSessionEnd, closeShutdown, closeLockDelay, closeBattery, closeUnknown} {
		e, ok := mdmjournal.Event(mdmjournal.Record{Kind: "vault-closed", Fields: map[string]string{"reason": string(why)}})
		if !ok || e.GetVaultChange().Closing == 0 {
			t.Errorf("%s: %v", why, e)
		}
	}
	for _, err := range []error{nil, errVaultWrong, errVaultWait, errVaultTPMWait, errVaultUnanswered, errVaultBusy} {
		if _, ok := mdmjournal.Event(mdmjournal.Record{Kind: "activation-code", Fields: map[string]string{"outcome": codeOutcome(err)}}); !ok {
			t.Errorf("%v: %s", err, codeOutcome(err))
		}
	}
	reasons := []string{"origin", "interrupted", "battery", "source", "not-recorded", "not-started", systemUpdateReason(errSystemChanged), systemUpdateReason(errSystemCurrent),
		systemUpdateReason(errSystemOlder), systemUpdateReason(context.Canceled), systemUpdateReason(os.ErrInvalid),
		isletUpdateReason(errIsletRunning), isletUpdateReason(errIsletUsed), isletUpdateReason(errIsletOffer), isletUpdateReason(errGuestRefused), "disk"}
	for _, reason := range reasons {
		e, ok := mdmjournal.Event(mdmjournal.Record{Kind: "update-failed", Fields: map[string]string{"what": "system", "reason": reason}})
		if !ok || e.GetUpdateResult().Failure == 0 {
			t.Errorf("%s: %v", reason, e)
		}
	}
}

func TestUpdateDoneAudit(t *testing.T) {
	got := journalLines(t, "update-done", func() {
		auditUpdateDone("system", "", "2.1")
		auditUpdateDone("islet", "travail", "3 x")
		auditUpdateDone("guest-service", "travail", "")
	})
	wantLines(t, got, "update-done what=system version=2.1", "update-done what=islet islet=travail", "update-done what=guest-service islet=travail")
}
