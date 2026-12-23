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

// The key is made with the first code, a new pair drawn with a new one,
// which needs the current one, and goes with the code only while no vault
// depends on it.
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
	if again.Public() == nil || string(again.Public()) == string(public) {
		t.Fatal("the same key under the new code")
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
	if got, err := private.Open(token); err != nil || string(got) != string(recovery) {
		t.Fatal("the token does not hold the recovery key")
	}
	if err := v.Close(ctx); err != nil {
		t.Fatal(err)
	}
	former := token
	// The organisation allows no administration here: the code still
	// recovers the vault, and it alone, the mode closed (ARCHITECTURE.md
	// 12.10).
	a.CloseWhen(func() bool { return true })
	if _, err := k.private("le code de l’atelier"); !errors.Is(err, admin.ErrClosed) {
		t.Fatalf("the data of another person: %v", err)
	}
	if err := v.RecoverByAdministrator(ctx, "faux", "un nouveau secret", false); !errors.Is(err, admin.ErrWrong) {
		t.Fatalf("a wrong code: %v", err)
	}
	if err := v.RecoverByAdministrator(ctx, "le code de l’atelier", "un nouveau secret", false); err != nil {
		t.Fatal(err)
	}
	if string(secret) != "un nouveau secret" || string(token) == string(former) || !open {
		t.Fatal("not recovered")
	}
	if a.State().Open {
		t.Fatal("the recovery opened the administrator mode")
	}
	if _, err := k.private("le code de l’atelier"); !errors.Is(err, admin.ErrClosed) {
		t.Fatalf("the recovery let the data of another person out: %v", err)
	}
	if err := k.setCode("le code de l’atelier", "un autre code"); !errors.Is(err, admin.ErrClosed) {
		t.Fatalf("the code changed: %v", err)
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
	if got, err := private.Open(token); reseals != 1 || err != nil || string(got) != string(recovery) || tokenKey != recoverykey.Print(k.Public()) {
		t.Fatalf("not resealed: %d %v", reseals, err)
	}
	if err := v.Open(ctx, "le secret"); err != nil || reseals != 1 {
		t.Fatalf("resealed again: %d %v", reseals, err)
	}
}

// After a change of the code, a vault not opened since is still recovered
// by the new code, through the key of before kept for it; once its token
// is for the key of now, the key of before goes. A vault opened since
// takes the new lock at its opening, which forgets the key of before.
func TestFormerKeyWhileAVaultNeedsIt(t *testing.T) {
	for _, way := range []string{"recovery", "opening"} {
		t.Run(way, func(t *testing.T) {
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
			exists, open := false, false
			var recovery, token, secret []byte
			var tokenKey string
			v := newVaults(1000, func() string { return "p1" }, testCodes)
			v.recovery, v.admin = k, a
			v.call = func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
				out := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
				switch r.Operation {
				case vaultv1.Operation_OPERATION_CREATE:
					exists, open, secret, recovery, token, tokenKey = true, true, r.Secret, r.Recovery, r.Token, r.TokenKey
				case vaultv1.Operation_OPERATION_OPEN:
					if string(r.Secret) != string(secret) {
						out.Outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
					} else {
						open = true
					}
				case vaultv1.Operation_OPERATION_TOKEN:
					out.Token, out.TokenKey = token, tokenKey
				case vaultv1.Operation_OPERATION_RESEAL:
					recovery, token, tokenKey = append([]byte(nil), r.NewRecovery...), r.Token, r.TokenKey
				case vaultv1.Operation_OPERATION_RECOVER:
					if string(r.Recovery) != string(recovery) {
						out.Outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
					} else {
						open, secret, recovery, token, tokenKey = true, append([]byte(nil), r.NewSecret...), append([]byte(nil), r.NewRecovery...), r.Token, r.TokenKey
					}
				case vaultv1.Operation_OPERATION_CLOSE:
					open = false
				}
				out.Exists, out.Open = exists, open
				return out, nil
			}
			// The tokens of the vaults present, as the service gives them.
			k.token = func(ctx context.Context, person string) (string, bool, error) {
				r, err := v.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: 1000, Person: person})
				return r.TokenKey, len(r.Token) > 0, err
			}
			k.tickets = func() (map[string]bool, bool) { return nil, true }
			ctx := context.Background()
			if err := v.Create(ctx, "le secret de Marie", false); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(vaults, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(vaults, "p1.luks"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := v.Close(ctx); err != nil {
				t.Fatal(err)
			}
			first := tokenKey
			if err := a.Unlock("le code de l’atelier"); err != nil {
				t.Fatal(err)
			}
			if err := k.setCode("le code de l’atelier", "un code nouveau"); err != nil {
				t.Fatal(err)
			}
			if recoverykey.Print(k.Public()) == first || len(a.FormerPrints()) != 1 || a.FormerPrints()[0] != first {
				t.Fatalf("the key of before not kept for the vault: %v", a.FormerPrints())
			}
			switch way {
			case "recovery":
				if err := v.RecoverByAdministrator(ctx, "le code de l’atelier", "un autre secret", false); !errors.Is(err, admin.ErrWrong) {
					t.Fatalf("recovered by the code of before: %v", err)
				}
				if err := v.RecoverByAdministrator(ctx, "un code nouveau", "un autre secret", false); err != nil {
					t.Fatal(err)
				}
			case "opening":
				if err := v.Open(ctx, "le secret de Marie"); err != nil {
					t.Fatal(err)
				}
			}
			if tokenKey != recoverykey.Print(k.Public()) || len(a.FormerPrints()) != 0 {
				t.Fatalf("the key of before kept: %v", a.FormerPrints())
			}
			keys, err := k.private("un code nouveau")
			if err != nil || len(keys) != 1 {
				t.Fatalf("keys: %d %v", len(keys), err)
			}
			if got, err := keys.Open(token); err != nil || string(got) != string(recovery) {
				t.Fatal("the token of now not opened")
			}
			// A change with no vault sealed for the key of now keeps none.
			if err := a.Unlock("un code nouveau"); err != nil {
				t.Fatal(err)
			}
			os.Remove(filepath.Join(vaults, "p1.luks"))
			if err := k.setCode("un code nouveau", "un troisième code"); err != nil || len(a.FormerPrints()) != 0 {
				t.Fatalf("kept without a vault: %v %v", err, a.FormerPrints())
			}
		})
	}
}
