package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/policy"
)

// The creation, authorization and recovery screens can outlive a policy
// revision. Each operation must use the current minimum for a new code
// while continuing to accept a shorter code already in use.
func TestVaultMinimumChangedDuringSetup(t *testing.T) {
	for _, tc := range []struct {
		name, previous, short, valid string
	}{
		{"PIN", "1234", "1234567", "12345678"},
		{"long", "ancien code", strings.Repeat("é", 15), strings.Repeat("é", 16)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store, err := policystore.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			var v *vaults
			if tc.name == "PIN" {
				v, _, _ = pinVaults(t)
			} else {
				v, _, _ = testVaults(t)
			}
			v.policy = func() policy.Policy { return store.Effective("p1") }
			set := func(p policy.Policy) {
				t.Helper()
				if _, err := store.Set("p1", p); err != nil {
					t.Fatal(err)
				}
			}
			strict := policy.Policy{PINMin: &policy.Setting[int]{Value: 8, Imposed: true}, CodeMin: &policy.Setting[int]{Value: 16, Imposed: true}}
			set(testCodes())
			recovery, err := v.RecoveryCode()
			if err != nil {
				t.Fatal(err)
			}
			set(strict)
			if err := v.Create(ctx, tc.short, false); !errors.Is(err, errVaultShort) {
				t.Fatalf("creation: %v", err)
			}
			set(testCodes())
			if err := v.Create(ctx, tc.previous, false); err != nil {
				t.Fatal(err)
			}
			ticket, err := v.AuthorizeChange(ctx, tc.previous)
			if err != nil {
				t.Fatal(err)
			}
			set(strict)
			if err := v.FinishChange(ctx, ticket, tc.short, false); !errors.Is(err, errVaultShort) {
				t.Fatalf("change: %v", err)
			}
			if err := v.FinishChange(ctx, ticket, tc.valid, false); !errors.Is(err, errVaultChangeExpired) {
				t.Fatalf("consumed ticket: %v", err)
			}
			if err := v.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if err := v.Open(ctx, tc.previous); err != nil {
				t.Fatalf("existing code refused: %v", err)
			}
			if err := v.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := v.Recover(ctx, recovery, tc.short, false); !errors.Is(err, errVaultShort) {
				t.Fatalf("recovery: %v", err)
			}
			if _, err := v.Recover(ctx, recovery, tc.valid, false); err != nil {
				t.Fatalf("minimum length: %v", err)
			}
			if err := v.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if err := v.Open(ctx, tc.valid); err != nil {
				t.Fatalf("after recovery: %v", err)
			}
		})
	}
}
