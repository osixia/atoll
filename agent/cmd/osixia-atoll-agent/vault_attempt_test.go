package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// A try is counted, in memory and in the file, before the service checks
// it, and the service is asked without the cancellation of the client: a
// client cutting the connection gets no try for free.
func TestVaultTryCountedBeforeCheck(t *testing.T) {
	v, _, _ := testVaults(t)
	path := filepath.Join(t.TempDir(), "tries.json")
	v.tries = openTries(path, nil)
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(ctx); err != nil {
		t.Fatal(err)
	}
	served := v.call
	checked := 0
	gone, cancel := context.WithCancel(ctx)
	v.call = func(c context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_OPEN {
			checked++
			// The client cuts while the service checks.
			cancel()
			if c.Err() != nil {
				t.Errorf("the check asked with the cancellation of the client: %v", c.Err())
			}
			if v.refused != checked || openTries(path, nil).Refused("p1") != checked {
				t.Errorf("try %d not counted before the check: %d in memory, %d kept", checked, v.refused, openTries(path, nil).Refused("p1"))
			}
		}
		return served(c, r)
	}
	if err := v.Open(gone, "wrong"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("client gone: %v", err)
	}
	if v.refused != 1 || openTries(path, nil).Refused("p1") != 1 {
		t.Fatalf("wrong try: %d, kept %d", v.refused, openTries(path, nil).Refused("p1"))
	}
	// The service failing: the try stays counted.
	v.call = func(c context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_OPEN {
			return nil, errors.New("cut")
		}
		return served(c, r)
	}
	if err := v.Open(ctx, "anything"); !errors.Is(err, errVaultFailed) {
		t.Fatalf("service failing: %v", err)
	}
	if v.refused != 2 || openTries(path, nil).Refused("p1") != 2 {
		t.Fatalf("try of unknown outcome given back: %d", v.refused)
	}
	// Refused before any check (vault busy): given back.
	v.call = func(c context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_OPEN {
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_BUSY, Exists: true}, nil
		}
		return served(c, r)
	}
	if err := v.Open(ctx, "anything"); !errors.Is(err, errVaultBusy) {
		t.Fatalf("busy: %v", err)
	}
	if v.refused != 2 || openTries(path, nil).Refused("p1") != 2 {
		t.Fatalf("busy counted: %d", v.refused)
	}
	// The right one forgets them.
	v.call = served
	if err := v.Open(ctx, "right secret"); err != nil {
		t.Fatal(err)
	}
	if v.refused != 0 || openTries(path, nil).Refused("p1") != 0 {
		t.Fatalf("right: %d", v.refused)
	}
}

// The check of the unlock, cut by the client, is counted all the same.
func TestCheckUnlockCountedClientGone(t *testing.T) {
	v, _, _ := testVaults(t)
	path := filepath.Join(t.TempDir(), "tries.json")
	v.tries = openTries(path, nil)
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	// The client cuts while the service checks.
	served := v.call
	gone, cancel := context.WithCancel(ctx)
	v.call = func(c context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_VERIFY {
			cancel()
			if c.Err() != nil {
				t.Errorf("the check asked with the cancellation of the client: %v", c.Err())
			}
		}
		return served(c, r)
	}
	if err := v.CheckUnlock(gone, "wrong"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("client gone: %v", err)
	}
	if n := openTries(path, nil).Refused("p1"); n != 1 {
		t.Fatalf("kept %d", n)
	}
	if err := v.CheckUnlock(ctx, "right secret"); err != nil {
		t.Fatal(err)
	}
	if n := openTries(path, nil).Refused("p1"); n != 0 {
		t.Fatalf("right, kept %d", n)
	}
}

// Opening a vault already open is a try as any other: wrong codes count and
// wait, and the right one alone forgets them.
func TestVaultOpenAlreadyOpenCounts(t *testing.T) {
	v, now, _ := testVaults(t)
	path := filepath.Join(t.TempDir(), "tries.json")
	v.tries = openTries(path, nil)
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	for i := range vaultFreeTries {
		if err := v.Open(ctx, "wrong"); !errors.Is(err, errVaultWrong) {
			t.Fatalf("wrong code %d: %v", i+1, err)
		}
	}
	if kept := openTries(path, nil).Refused("p1"); v.refused != vaultFreeTries || kept != vaultFreeTries {
		t.Fatalf("%d wrong tries in memory, %d kept", v.refused, kept)
	}
	if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultWait) {
		t.Fatalf("while waiting: %v", err)
	}
	*now = now.Add(vaultFirstWait)
	if err := v.Open(ctx, "right secret"); err != nil || v.refused != 0 || openTries(path, nil).Refused("p1") != 0 {
		t.Fatalf("right code: %v, %d wrong tries left", err, v.refused)
	}
}
