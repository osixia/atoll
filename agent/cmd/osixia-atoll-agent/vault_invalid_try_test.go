package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A code no vault could have (not UTF-8, too long) is a wrong try, counted
// as such wherever a code is checked: at the opening, at the check of a
// change, at a change, at the unlock (ARCHITECTURE.md 6.0.1, « Essais »).
func TestInvalidCodeCounted(t *testing.T) {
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
	invalid := []string{"\xff\xfe", strings.Repeat("a", maxSecret+1)}
	check := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, errVaultWrong) || v.refused != 1 || openTries(path, nil).Refused("p1") != 1 {
			t.Fatalf("%s: %v, %d counted, %d kept", what, err, v.refused, openTries(path, nil).Refused("p1"))
		}
		// Forgotten for the next one, as after the right secret.
		v.refused, v.waitUntil = 0, time.Time{}
		v.tries.Right("p1")
	}
	for _, code := range invalid {
		_, err := v.AuthorizeChange(ctx, code)
		check("authorize a change", err)
		check("change", v.Change(ctx, code, "another secret", false))
		check("unlock", v.CheckUnlock(ctx, code))
	}
	if err := v.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for _, code := range invalid {
		check("open", v.Open(ctx, code))
	}
}
