package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// The key is made with the first code, kept under a new one, which needs
// the current one, and goes with the code only while no vault depends on
// it.
func TestRecoveryKeyFollowsTheCode(t *testing.T) {
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	vaults := filepath.Join(dir, "vaults")
	k := newAdminRecovery(a, vaults)
	if err := k.setCode("", "le code de l’atelier"); err != nil {
		t.Fatal(err)
	}
	public := k.Public()
	if public == nil || !a.State().Protected {
		t.Fatal("no key with the code")
	}
	if err := k.setCode("faux", "un code nouveau"); !errors.Is(err, admin.ErrWrong) {
		t.Fatalf("changed without the current code: %v", err)
	}
	if err := k.setCode("le code de l’atelier", "un code nouveau"); err != nil {
		t.Fatal(err)
	}
	reopened, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	again := newAdminRecovery(reopened, vaults)
	if string(again.Public()) != string(public) {
		t.Fatal("another key under the new code")
	}
	if _, err := again.private("un code nouveau"); err != nil {
		t.Fatalf("the new code: %v", err)
	}
	if err := os.MkdirAll(vaults, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaults, "p1.luks"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.setCode("", ""); !errors.Is(err, errRecoveryKept) || !a.State().Protected {
		t.Fatalf("removed while a vault depends on it: %v", err)
	}
	os.Remove(filepath.Join(vaults, "p1.luks"))
	if err := k.setCode("", ""); err != nil || k.Public() != nil || a.State().Protected {
		t.Fatalf("not removed: %v", err)
	}
}

// With the key, a vault is made with a recovery key sealed for it, nothing
// shown; the administrator code opens it again, the person choosing a new
// secret, a new key sealed again.
func TestRecoverByAdministrator(t *testing.T) {
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
	if err := k.setCode("", "le code de l’atelier"); err != nil {
		t.Fatal(err)
	}
	exists, open := false, false
	var recovery, token, secret []byte
	v := newVaults(1000, func() string { return "p1" }, testCodes)
	v.recovery, v.admin = k, a
	v.call = func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		out := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
		switch r.Operation {
		case vaultv1.Operation_OPERATION_CREATE:
			if len(r.Token) == 0 {
				t.Fatal("created without a token")
			}
			exists, open, secret, recovery, token = true, true, r.Secret, r.Recovery, r.Token
		case vaultv1.Operation_OPERATION_TOKEN:
			out.Token = token
		case vaultv1.Operation_OPERATION_RECOVER:
			if string(r.Recovery) != string(recovery) {
				out.Outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
			} else {
				open, secret, recovery, token = true, r.NewSecret, r.NewRecovery, r.Token
			}
		case vaultv1.Operation_OPERATION_CLOSE:
			open = false
		}
		out.Exists, out.Open = exists, open
		return out, nil
	}
	ctx := context.Background()
	if code, err := v.RecoveryCode(); err != nil || code != "" {
		t.Fatalf("a code shown: %q %v", code, err)
	}
	if err := v.Create(ctx, "le secret de Marie", false); err != nil {
		t.Fatal(err)
	}
	private, _ := k.private("le code de l’atelier")
	if got, err := recoverykey.Open(private, token); err != nil || string(got) != string(recovery) {
		t.Fatal("the token does not hold the recovery key")
	}
	if err := v.Close(ctx); err != nil {
		t.Fatal(err)
	}
	former := token
	if err := v.RecoverByAdministrator(ctx, "faux", "un nouveau secret", false); !errors.Is(err, admin.ErrWrong) {
		t.Fatalf("a wrong code: %v", err)
	}
	if err := v.RecoverByAdministrator(ctx, "le code de l’atelier", "un nouveau secret", false); err != nil {
		t.Fatal(err)
	}
	if string(secret) != "un nouveau secret" || string(token) == string(former) || !open {
		t.Fatal("not recovered")
	}
}

// A vault without the lock of the administrator, made before the code was
// set, gets it at its next opening, once; the token then holds its new
// recovery key.
func TestResealAtOpening(t *testing.T) {
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
	if err := k.setCode("", "le code de l’atelier"); err != nil {
		t.Fatal(err)
	}
	var recovery, token []byte
	var tokenKey string
	reseals := 0
	v := newVaults(1000, func() string { return "p1" }, testCodes)
	v.recovery, v.admin = k, a
	v.call = func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		out := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE, Exists: true, Open: true}
		switch r.Operation {
		case vaultv1.Operation_OPERATION_OPEN:
			if string(r.Secret) != "le secret" {
				out.Outcome, out.Open = vaultv1.Outcome_OUTCOME_WRONG_SECRET, false
			}
		case vaultv1.Operation_OPERATION_TOKEN:
			out.Token, out.TokenKey = token, tokenKey
		case vaultv1.Operation_OPERATION_RESEAL:
			reseals++
			recovery, token, tokenKey = r.NewRecovery, r.Token, r.TokenKey
		}
		return out, nil
	}
	ctx := context.Background()
	if err := v.Open(ctx, "le secret"); err != nil {
		t.Fatal(err)
	}
	private, _ := k.private("le code de l’atelier")
	if got, err := recoverykey.Open(private, token); reseals != 1 || err != nil || string(got) != string(recovery) || tokenKey != recoverykey.Print(k.Public()) {
		t.Fatalf("not resealed: %d %v", reseals, err)
	}
	if err := v.Open(ctx, "le secret"); err != nil || reseals != 1 {
		t.Fatalf("resealed again: %d %v", reseals, err)
	}
}
