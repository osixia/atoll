package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/retained"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// Reload the files as a new agent would. A failed Forget may have removed
// the key from memory without having been able to replace its file.
func reloadDeletion(t *testing.T, d *personDeletion) {
	t.Helper()
	tr := d.transfers
	var err error
	tr.people, err = openPersons(tr.people.path)
	if err != nil {
		t.Fatal(err)
	}
	tr.admitted, err = openAdmissions(tr.admitted.path, tr.people.Current, func() bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := tr.vaults
	v.keys = openKeys(v.keys.path)
	v.pins = openPins(v.pins.path, nil)
	if v.pins.broken || v.keys.broken {
		t.Fatal("unreadable credential store")
	}
	d.retained = retained.Open(filepath.Join(filepath.Dir(v.keys.path), "retained.json"))
	tr.pending, err = openPendingImports(tr.pending.dir, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRemovalInterruptedWrites(t *testing.T) {
	// Only credentials whose revocation has already reached disk may
	// disappear before the next start. The vault service runs last.
	for _, cut := range []struct {
		step                 string
		activation, pin, key bool
		erasures             int
	}{
		{"identity", true, true, true, 0},
		{"activation", true, true, true, 0},
		{"PIN", false, true, true, 0},
		{"security-key", false, false, true, 0},
		{"completion", false, false, false, 1},
	} {
		step := cut.step
		t.Run(step, func(t *testing.T) {
			d, id, _, calls := deletionComputer(t)
			tr := d.transfers
			me := tr.people.Current()
			v := tr.vaults
			v.pins.f.People[me] = pinEntry{Key: &sealedKey{Public: []byte("other"), Private: []byte("other")}}
			if err := v.pins.save(); err != nil {
				t.Fatal(err)
			}
			if err := v.keys.save(); err != nil {
				t.Fatal(err)
			}
			// Redirect only the interrupted write to an existing directory.
			var path *string
			switch step {
			case "identity", "completion":
				path = &tr.people.path
			case "activation":
				path = &tr.admitted.path
			case "PIN":
				path = &v.pins.path
			case "security-key":
				path = &v.keys.path
			}
			original := *path
			blocked := t.TempDir()
			erase := v.call
			if step == "completion" {
				v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
					*path = blocked
					return erase(ctx, r)
				}
			} else {
				*path = blocked
			}
			var failed *os.LinkError
			if err := d.Remove(t.Context(), id); !errors.As(err, &failed) || failed.New != blocked {
				t.Fatalf("expected a failed file replacement: %v", err)
			}
			*path = original
			v.call = erase
			if *calls != cut.erasures {
				t.Fatalf("erase calls: %d", *calls)
			}
			reloadDeletion(t, d)
			if (tr.admitted.f.People[id] != nil) != cut.activation || v.pins.Has(id) != cut.pin || v.keys.Has(id) != cut.key {
				t.Fatal("unexpected revocation order on disk")
			}
			if step == "identity" {
				if !tr.people.Known(id) || tr.people.WasRemoved(id) || len(d.retained.Of(id)) != 1 {
					t.Fatal("access removed before the decision was durable")
				}
				if err := d.Resume(t.Context()); err != nil || *calls != 0 {
					t.Fatalf("unexpected cleanup: %v", err)
				}
				return
			}
			if tr.people.Known(id) || !tr.people.WasRemoved(id) || len(tr.people.pendingRemovals()) != 1 {
				t.Fatal("lost the pending removal")
			}
			if err := tr.people.restoreImportedPerson(id, "Exemple"); !errors.Is(err, errPersonUnknown) {
				t.Fatalf("repair during removal: %v", err)
			}

			if err := d.Resume(t.Context()); err != nil {
				t.Fatal(err)
			}
			reloadDeletion(t, d)
			if tr.people.Known(id) || !tr.people.WasRemoved(id) || len(tr.people.pendingRemovals()) != 0 || tr.admitted.f.People[id] != nil || v.pins.Has(id) || v.keys.Has(id) || len(d.retained.Of(id)) != 0 {
				t.Fatal("incomplete cleanup after restart")
			}
			if !tr.admitted.isAdmitted(me) || !v.pins.Has(me) || !v.keys.Has(me) || len(d.retained.Of(me)) != 1 {
				t.Fatal("other person's access changed")
			}
			before := *calls
			if err := d.Resume(t.Context()); err != nil || *calls != before {
				t.Fatalf("cleanup replayed: %v", err)
			}
		})
	}
}

func TestRemovePendingImportBeforeVaultBusy(t *testing.T) {
	d, id, _, _ := deletionComputer(t)
	tr := d.transfers
	code := strings.Repeat("A", recoveryLength)
	person := policybundle.Person{Name: "Exemple", Settings: true, Agent: map[string][]byte{"archipelagos.pb": {}}}
	if err := tr.pending.Prepare(t.Context(), id, code, person, nil, nil, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	if !tr.pending.Exists(id) {
		t.Fatal("missing pending import")
	}
	erase := tr.vaults.call
	tr.vaults.call = func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_BUSY}, nil
	}
	if err := d.Remove(t.Context(), id); !errors.Is(err, errVaultBusy) {
		t.Fatalf("busy vault: %v", err)
	}
	tr.vaults.call = erase
	reloadDeletion(t, d)
	if tr.pending.Exists(id) || tr.admitted.f.People[id] != nil || tr.people.Known(id) {
		t.Fatal("pending import survived removal")
	}
	if _, err := os.Stat(filepath.Join(tr.pending.dir, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("import directory: %v", err)
	}
	if err := d.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
}
