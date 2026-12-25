package main

import (
	"context"
	"errors"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"strings"
	"testing"
	"time"
)

func changeVault(t *testing.T) *vaults {
	t.Helper()
	v, _, _ := testVaults(t)
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(context.Background(), "right secret", false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.mu.Lock(); defer v.mu.Unlock(); v.dropChange() })
	return v
}

func TestVaultChangeTwoSteps(t *testing.T) {
	ctx := context.Background()
	v := changeVault(t)
	if _, err := v.AuthorizeChange(ctx, "wrong"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("wrong current: %v", err)
	}
	if v.change != nil {
		t.Fatal("wrong code authorized")
	}
	ticket, err := v.AuthorizeChange(ctx, "right secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(ticket) != 64 {
		t.Fatal("ticket is not random 256 bits")
	}
	if err := v.FinishChange(ctx, strings.Repeat("0", 64), "new secret", false); !errors.Is(err, errVaultChangeExpired) {
		t.Fatalf("forged: %v", err)
	}
	a := v.change
	if err := v.FinishChange(ctx, ticket, "new secret", false); err != nil {
		t.Fatal(err)
	}
	if strings.Trim(string(a.given), "\x00") != "" {
		t.Fatal("key retained")
	}
	if err := v.FinishChange(ctx, ticket, "other secret", false); !errors.Is(err, errVaultChangeExpired) {
		t.Fatalf("replay: %v", err)
	}
	if err := v.Change(ctx, "new secret", "another secret", false); err != nil {
		t.Fatal(err)
	}
}

func TestVaultChangeTicketRevocation(t *testing.T) {
	for _, kind := range []string{"cancel", "expired", "person", "close", "replace", "invalid-new", "cancelled-context", "forget", "legacy-change"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			v := changeVault(t)
			ticket, err := v.AuthorizeChange(ctx, "right secret")
			if err != nil {
				t.Fatal(err)
			}
			a := v.change
			switch kind {
			case "cancel":
				v.CancelChange(ticket)
			case "expired":
				v.now = func() time.Time { return a.until }
			case "person":
				v.person = func() string { return "p2" }
			case "close":
				if err := v.Close(ctx); err != nil {
					t.Fatal(err)
				}
			case "replace":
				if _, err := v.AuthorizeChange(ctx, "right secret"); err != nil {
					t.Fatal(err)
				}
			case "invalid-new":
				if err := v.FinishChange(ctx, ticket, "short", false); !errors.Is(err, errVaultShort) {
					t.Fatal(err)
				}
			case "cancelled-context":
				c, cancel := context.WithCancel(ctx)
				cancel()
				if err := v.FinishChange(c, ticket, "new secret", false); !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case "forget":
				v.Forget()
			case "legacy-change":
				if err := v.Change(ctx, "right secret", "new secret", false); err != nil {
					t.Fatal(err)
				}
			}
			if err := v.FinishChange(ctx, ticket, "next secret", false); !errors.Is(err, errVaultChangeExpired) {
				t.Fatalf("revoked ticket: %v", err)
			}
			if strings.Trim(string(a.given), "\x00") != "" {
				t.Fatal("key not cleared")
			}
		})
	}
}

func TestVaultChangeVerificationCountsWrongTries(t *testing.T) {
	v := changeVault(t)
	ctx := context.Background()
	for range vaultFreeTries {
		if _, err := v.AuthorizeChange(ctx, "wrong"); !errors.Is(err, errVaultWrong) {
			t.Fatal(err)
		}
	}
	if _, err := v.AuthorizeChange(ctx, "right secret"); !errors.Is(err, errVaultWait) {
		t.Fatalf("no wait: %v", err)
	}
}

func TestVaultChangeKeyTwoSteps(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{"key", "code", "swapped-key"} {
		t.Run(target, func(t *testing.T) {
			v, key, _ := keyVaults(t)
			v.RecoveryCode()
			if err := v.Create(ctx, "1234", true); err != nil {
				t.Fatal(err)
			}
			ticket, err := v.AuthorizeChange(ctx, "1234")
			if err != nil {
				t.Fatal(err)
			}
			a := v.change
			if target == "swapped-key" {
				key.creds = map[string][]byte{}
			}
			err = v.FinishChange(ctx, ticket, "56789", target != "code")
			if target == "swapped-key" {
				if !errors.Is(err, errKeyOther) || key.pin != "1234" {
					t.Fatalf("swapped key changed: %v %s", err, key.pin)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if target == "key" && key.pin != "56789" {
					t.Fatal("key PIN unchanged")
				}
				if target == "code" && v.keys.Has("p1") {
					t.Fatal("key access not revoked")
				}
			}
			if strings.Trim(string(a.given), "\x00") != "" || strings.Trim(string(a.current), "\x00") != "" {
				t.Fatal("credentials retained")
			}
		})
	}
}

func TestVaultChangeTicketIsNotPublishedInSnapshots(t *testing.T) {
	v := changeVault(t)
	handler := withVault(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, v, func() {})
	request := &agentv1.Request{Action: agentv1.Action_ACTION_AUTHORIZE_VAULT_CHANGE, VaultCurrentSecret: "right secret"}
	response := handler(context.Background(), request)
	if response.Error != "" || len(response.VaultChangeTicket) != 64 || request.VaultCurrentSecret != "" {
		t.Fatalf("authorization not private: error=%q", response.Error)
	}
	snapshot := handler(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if snapshot.VaultChangeTicket != "" {
		t.Fatal("ticket in snapshot")
	}
}

// The lid closed or the computer locked, a change authorized before is
// forgotten, even while other work is waited for, and one authorized by a
// check admitted before the lock too: nothing that opens the vault stays.
func TestVaultChangeForgottenAtTheLock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v := changeVault(t)
	pending := func() *vaultChange { v.mu.Lock(); defer v.mu.Unlock(); return v.change }
	authorize := func() (string, *vaultChange) {
		t.Helper()
		ticket, err := v.AuthorizeChange(ctx, "right secret")
		if err != nil {
			t.Fatal(err)
		}
		return ticket, pending()
	}
	forgotten := func(what string, a *vaultChange) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); pending() != nil; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: still there", what)
			}
		}
		if strings.Trim(string(a.given), "\x00") != "" {
			t.Fatalf("%s: what opens the vault stays in the memory", what)
		}
	}
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	p := newStationPreparation(ctx, l, func() string { return "p1" },
		func(context.Context, string) error { return nil }, nil, func(bool) {}, nil, nil, nil, v.ForgetChange)
	l.changed = p.notify
	ticket, before := authorize()
	end, err := l.beginWork()
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.set(agentv1.StationLock_PHASE_PAUSED)
	l.mu.Unlock()
	p.notify()
	forgotten("before the lid closed", before)
	if err := v.FinishChange(ctx, ticket, "new secret", false); !errors.Is(err, errVaultChangeExpired) {
		t.Fatalf("finished after the lock: %v", err)
	}
	// The work admitted before is a check, which ends after the lock.
	_, late := authorize()
	end()
	forgotten("admitted before the lock", late)
	if err := v.Change(ctx, "right secret", "new secret", false); err != nil {
		t.Fatalf("code changed all the same: %v", err)
	}
}
