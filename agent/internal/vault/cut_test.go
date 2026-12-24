package vault

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// The name of a new vault is on the disk before it is said made; not put
// there, the vault is not made at all.
func TestCreateSyncsDirectory(t *testing.T) {
	v, f := newFake(t)
	image := filepath.Join(v.Images, "p1.luks")
	synced := false
	v.SyncDir = func(dir string) error {
		_, err := os.Lstat(image)
		synced = dir == v.Images && err == nil
		return nil
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !synced {
		t.Fatalf("%v, directory synchronised after the renaming: %v", r, synced)
	}
	v, f = newFake(t)
	v.SyncDir = func(string) error { return errors.New("disk") }
	r, err := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE, Uid: testUID, Person: "p1", Secret: []byte("secret"), Recovery: []byte("RECOVERY")})
	if err == nil || r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || r.Exists || r.Open || len(f.opened) != 0 || len(f.mounts) != 0 {
		t.Fatalf("not synchronised: %v %v", r, err)
	}
	// The real one.
	v, _ = newFake(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
}

// cutAt has the tools stop working from the nth on, as after a power cut.
func cutAt(v *Vaults, f *fake, n int) *int {
	ran := 0
	v.Run = func(ctx context.Context, keys [][]byte, name string, args ...string) error {
		if ran++; n > 0 && ran >= n {
			return errors.New("cut")
		}
		return f.run(ctx, keys, name, args...)
	}
	return &ran
}

// A change and a recovery cut before each tool they run: a key the person
// has still opens. For the recovery, the former recovery key as long as it
// was not removed, the new secret otherwise: never the new recovery key
// alone, which nobody was shown.
func TestCutLeavesAKeyOfThePerson(t *testing.T) {
	for _, c := range []struct {
		name    string
		request *vaultv1.Request
		slots   map[string]string
		// has tells whether the person can open slots.
		has func(slots map[string]string) bool
	}{
		{"change", &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: []byte("old"), NewSecret: []byte("new")},
			map[string]string{"0": "old", "1": "RECOVERY"}, func(s map[string]string) bool {
				return (s["0"] == "old" || s["0"] == "new" || s["2"] == "old" || s["2"] == "new") && s["1"] == "RECOVERY"
			}},
		{"change after a cut", &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: []byte("old"), NewSecret: []byte("new")},
			map[string]string{"2": "old", "1": "RECOVERY"}, func(s map[string]string) bool {
				return s["0"] == "old" || s["0"] == "new" || s["2"] == "old" || s["2"] == "new"
			}},
		// What osixia-atoll-agent asks once a change cut is over: the
		// secret in place of itself, the other one gone.
		{"same secret", &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: []byte("old"), NewSecret: []byte("old")},
			map[string]string{"0": "old", "2": "other", "1": "RECOVERY"}, func(s map[string]string) bool {
				return s["0"] == "old" || s["2"] == "old"
			}},
		{"same secret, in the spare", &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: []byte("old"), NewSecret: []byte("old")},
			map[string]string{"0": "other", "2": "old", "1": "RECOVERY"}, func(s map[string]string) bool {
				return s["0"] == "old" || s["2"] == "old"
			}},
		{"recovery", &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RECOVER, Recovery: []byte("RECOVERY"), NewSecret: []byte("new"), NewRecovery: []byte("RECOVERY2")},
			map[string]string{"0": "old", "1": "RECOVERY"}, func(s map[string]string) bool {
				return s["1"] == "RECOVERY" || s["0"] == "new"
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for n := 0; ; n++ {
				v, f := newFake(t)
				do(t, v, vaultv1.Operation_OPERATION_CREATE, "old")
				image := filepath.Join(v.Images, "p1.luks.new")
				f.formats[image] = maps.Clone(c.slots)
				ran := cutAt(v, f, n)
				c.request.Uid, c.request.Person = testUID, "p1"
				r, _ := v.Do(context.Background(), c.request)
				slots := f.formats[image]
				if !c.has(slots) {
					t.Fatalf("cut at %d: %v", n, slots)
				}
				if n == 0 && (r.Outcome != vaultv1.Outcome_OUTCOME_DONE || len(slots) != 2 || slots["0"] != string(c.request.NewSecret)) {
					t.Fatalf("to the end: %v %v", r, slots)
				}
				// A wrong secret is only said before anything changed.
				if r.Outcome == vaultv1.Outcome_OUTCOME_WRONG_SECRET && !maps.Equal(slots, c.slots) {
					t.Fatalf("cut at %d said wrong, the header changed: %v", n, slots)
				}
				if n > 0 && *ran < n {
					return
				}
			}
		})
	}
}

// The recovery key made again or replaced, cut before each tool: the vault
// has the token of the recovery key in its header, or none, which the next
// opening makes again, never that of a key gone.
func TestCutLeavesNoStaleToken(t *testing.T) {
	for name, request := range map[string]*vaultv1.Request{
		"reseal":   {Operation: vaultv1.Operation_OPERATION_RESEAL, Secret: []byte("old")},
		"recovery": {Operation: vaultv1.Operation_OPERATION_RECOVER, Recovery: []byte("RECOVERY"), NewSecret: []byte("new")},
	} {
		t.Run(name, func(t *testing.T) {
			for n := 0; ; n++ {
				v, f := newFake(t)
				do(t, v, vaultv1.Operation_OPERATION_CREATE, "old")
				image := filepath.Join(v.Images, "p1.luks")
				if err := v.putToken(context.Background(), image, []byte("of RECOVERY"), "print"); err != nil {
					t.Fatal(err)
				}
				ran := cutAt(v, f, n)
				request.Uid, request.Person = testUID, "p1"
				request.NewRecovery, request.Token, request.TokenKey = []byte("RECOVERY2"), []byte("of RECOVERY2"), "print"
				r, _ := v.Do(context.Background(), request)
				_, token, _, err := v.token(context.Background(), who{uid: testUID, person: "p1"})
				if err != nil {
					t.Fatal(err)
				}
				slots := f.formats[image+".new"]
				if token != nil && string(token) != "of "+slots["1"] && string(token) != "of "+slots["3"] {
					t.Fatalf("cut at %d: token %q, header %v", n, token, slots)
				}
				if n == 0 && (r.Outcome != vaultv1.Outcome_OUTCOME_DONE || string(token) != "of RECOVERY2") {
					t.Fatalf("to the end: %v, token %q", r, token)
				}
				if n > 0 && *ran < n {
					return
				}
			}
		})
	}
}
