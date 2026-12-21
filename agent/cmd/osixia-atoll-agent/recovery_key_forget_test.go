package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/secretcode"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/portable"
)

// sealedFor is a computer with an administrator code: the vaults in
// vaults, their tokens in tokens (person: print of the key they are
// sealed for), as the service would give them.
type sealedFor struct {
	k      *adminRecovery
	a      *admin.Admin
	vaults string
	tokens map[string]string
}

func newSealedFor(t *testing.T) *sealedFor {
	t.Helper()
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &sealedFor{a: a, vaults: filepath.Join(dir, "vaults"), tokens: map[string]string{}}
	s.k = newAdminRecovery(a, s.vaults)
	s.k.token = func(_ context.Context, person string) (string, bool, error) {
		print, has := s.tokens[person]
		return print, has, nil
	}
	if err := os.MkdirAll(s.vaults, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.k.setCode("", "le code de l’atelier"); err != nil {
		t.Fatal(err)
	}
	return s
}

// vault puts a vault of person sealed for the key of now.
func (s *sealedFor) vault(t *testing.T, person string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.vaults, person+".luks"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.tokens[person] = recoverykey.Print(s.k.Public())
}

// gone removes the vault of person, as the service does.
func (s *sealedFor) gone(person string) {
	os.Remove(filepath.Join(s.vaults, person+".luks"))
	delete(s.tokens, person)
}

// change changes the code, the key of before kept for what is sealed for
// it; it gives its print.
func (s *sealedFor) change(t *testing.T) string {
	t.Helper()
	first := recoverykey.Print(s.k.Public())
	if err := s.a.Unlock("le code de l’atelier"); err != nil {
		t.Fatal(err)
	}
	if err := s.k.setCode("le code de l’atelier", "un code nouveau"); err != nil {
		t.Fatal(err)
	}
	if got := s.a.FormerPrints(); len(got) != 1 || got[0] != first {
		t.Fatalf("the key of before not kept: %v", got)
	}
	return first
}

// A vault removed by its person takes with it a former key only it was
// sealed for; one another vault is sealed for stays.
func TestFormerKeyGoesWithItsVault(t *testing.T) {
	for _, other := range []bool{false, true} {
		s := newSealedFor(t)
		v := changeVault(t)
		v.recovery, v.admin = s.k, s.a
		s.vault(t, v.person())
		if other {
			s.vault(t, "p2")
		}
		first := s.change(t)
		v.prepareRemoval = func(context.Context) (func(), error) { return func() {}, nil }
		old := v.call
		v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
			if r.Operation == vaultv1.Operation_OPERATION_REMOVE {
				s.gone(v.person())
				return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
			}
			return old(ctx, r)
		}
		ctx := context.Background()
		verified, err := v.AuthorizeChange(ctx, "right secret")
		if err != nil {
			t.Fatal(err)
		}
		ticket, err := v.PrepareRemoval(ctx, verified)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Remove(ctx, ticket); err != nil {
			t.Fatal(err)
		}
		if got := s.a.FormerPrints(); other != slices.Contains(got, first) {
			t.Fatalf("another vault %v, kept %v", other, got)
		}
	}
}

// A person removed takes with her a former key only her vault was sealed
// for.
func TestFormerKeyGoesWithItsPerson(t *testing.T) {
	d, id, _, _ := deletionComputer(t)
	s := newSealedFor(t)
	d.transfers.recovery = s.k
	s.vault(t, id)
	first := s.change(t)
	old := d.transfers.vaults.call
	d.transfers.vaults.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		response, err := old(ctx, r)
		if err == nil && r.Operation == vaultv1.Operation_OPERATION_ERASE_PERSON {
			s.gone(r.Person)
		}
		return response, err
	}
	if err := d.Remove(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if got := s.a.FormerPrints(); slices.Contains(got, first) {
		t.Fatalf("kept: %v", got)
	}
}

// Data waiting for a person, sealed for the key of before, keeps it until
// it is taken, abandoned, even by an import cancelled, or sealed for the
// key of now; a vault still sealed for it keeps it then.
func TestFormerKeyGoesWithTheDataWaiting(t *testing.T) {
	for _, way := range []string{"taken", "abandoned", "abandoned by an import cancelled", "sealed for the key of now", "vault still sealed"} {
		t.Run(way, func(t *testing.T) {
			ctx := context.Background()
			s := newSealedFor(t)
			dir := t.TempDir()
			pending, err := openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), s.k)
			if err != nil {
				t.Fatal(err)
			}
			s.k.tickets = pending.RecoveryPrints
			pending.spaces = filepath.Join(dir, "spaces")
			id, err := newPersonID()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(pending.spaces, id), 0o700); err != nil {
				t.Fatal(err)
			}
			source, err := policybundle.NewSealer("", false)
			if err != nil {
				t.Fatal(err)
			}
			data := []byte("une lettre")
			sum := sha256.Sum256(data)
			file := portable.File{Path: "Documents/lettre.txt", Print: hex.EncodeToString(sum[:]), Size: int64(len(data))}
			var stream bytes.Buffer
			if err := source.SealStream(file.Print, file.Size, bytes.NewReader(data), &stream); err != nil {
				t.Fatal(err)
			}
			activation, err := secretcode.New()
			if err != nil {
				t.Fatal(err)
			}
			person := policybundle.Person{Key: "source", Name: "Alice", Settings: true, Files: []portable.File{file}}
			if err := pending.Prepare(ctx, id, activation, person, nil, source, fakeKey{"export/" + file.Print + ".stream": stream.Bytes()}, "1-2", "export"); err != nil {
				t.Fatal(err)
			}
			if way == "vault still sealed" {
				s.vault(t, "p2")
			}
			first := s.change(t)
			switch way {
			case "abandoned by an import cancelled":
				// A vault sealed for the key of now, its token read with the
				// context given, which an import cancelled has ended.
				s.vault(t, "p3")
				token := s.k.token
				s.k.token = func(ctx context.Context, person string) (string, bool, error) {
					if err := ctx.Err(); err != nil {
						return "", false, err
					}
					return token(ctx, person)
				}
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				if err := pending.Discard(cancelled, id); err != nil {
					t.Fatal(err)
				}
			case "sealed for the key of now":
				code, err := pending.Rekey(id, "un code nouveau")
				if err != nil || code == "" {
					t.Fatal(err)
				}
				if !pending.Exists(id) {
					t.Fatal("not waiting any more")
				}
				if prints, _ := pending.RecoveryPrints(); !prints[recoverykey.Print(s.k.Public())] || prints[first] {
					t.Fatalf("not sealed for the key of now: %v", prints)
				}
			case "taken":
				if err := pending.Unlock(id, activation); err != nil {
					t.Fatal(err)
				}
				pending.Confirm(id)
				if err := pending.Apply(ctx, id); err != nil {
					t.Fatal(err)
				}
			default:
				if err := pending.Discard(ctx, id); err != nil {
					t.Fatal(err)
				}
			}
			if pending.Exists(id) != (way == "sealed for the key of now") {
				t.Fatal("still waiting")
			}
			kept := slices.Contains(s.a.FormerPrints(), first)
			if kept != (way == "vault still sealed") {
				t.Fatalf("%s: kept %v", way, s.a.FormerPrints())
			}
		})
	}
}
