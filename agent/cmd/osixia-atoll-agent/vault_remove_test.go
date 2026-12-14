package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func TestVaultRemovalRequiresVerifiedAccessAndOptionalPolicy(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"success", "required-before", "required-after", "replay", "cancel", "changed-person", "expired", "prepare-failed"} {
		t.Run(kind, func(t *testing.T) {
			v := changeVault(t)
			required := false
			v.policy = func() policy.Policy {
				if required {
					return policy.Policy{Vault: &policy.Setting[bool]{Value: true, Imposed: true}, PINMin: testCodes().PINMin, CodeMin: testCodes().CodeMin}
				}
				return testCodes()
			}
			called := false
			released := false
			v.prepareRemoval = func(context.Context) (func(), error) {
				if kind == "prepare-failed" {
					return nil, errors.New("failed")
				}
				return func() { released = true }, nil
			}
			old := v.call
			v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
				if r.Operation == vaultv1.Operation_OPERATION_REMOVE {
					called = true
					return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
				}
				return old(ctx, r)
			}
			if _, err := v.PrepareRemoval(ctx, strings.Repeat("0", 64)); !errors.Is(err, errVaultChangeExpired) {
				t.Fatal("no verification required")
			}
			verified, err := v.AuthorizeChange(ctx, "right secret")
			if err != nil {
				t.Fatal(err)
			}
			a := v.change
			if kind == "required-before" {
				required = true
			}
			ticket, err := v.PrepareRemoval(ctx, verified)
			if strings.Trim(string(a.given), "\x00") != "" {
				t.Fatal("vault key kept during copy")
			}
			if kind == "required-before" {
				if !errors.Is(err, errVaultRequired) || called {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind == "required-after" {
				required = true
			}
			if kind == "cancel" {
				v.CancelChange(ticket)
			}
			if kind == "changed-person" {
				v.person = func() string { return "p2" }
			}
			if kind == "expired" {
				until := v.removal.until
				v.now = func() time.Time { return until }
			}
			err = v.Remove(ctx, ticket)
			success := kind == "success" || kind == "replay"
			if success {
				if err != nil || !called || !released {
					t.Fatalf("remove: %v", err)
				}
			} else if err == nil || called {
				t.Fatalf("unauthorized remove: %v", err)
			}
			if err := v.Remove(ctx, ticket); !errors.Is(err, errVaultChangeExpired) {
				t.Fatalf("ticket replay: %v", err)
			}
		})
	}
}
