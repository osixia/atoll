package vault

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// suspension stands for luksSuspend, luksResume, the freeze of the file
// system and the file cache, around the fake of vault_test.go: never the
// real ones.
type suspension struct {
	*fake
	images    string
	suspended map[string]bool // mapper names
	frozen    map[string]bool // spaces
	steps     []string
	// Failures to give, by step: "freeze", "luksSuspend", "luksResume",
	// "thaw", "drop".
	fail map[string]bool
	// suspendLeaves keeps the device suspended although luksSuspend fails.
	suspendLeaves bool
}

func newSuspension(t *testing.T) (*Vaults, *suspension) {
	v, f := newFake(t)
	s := &suspension{fake: f, images: v.Images, suspended: map[string]bool{}, frozen: map[string]bool{}, fail: map[string]bool{}}
	v.Run = s.run
	v.Suspended = func(name string) (bool, error) { return s.suspended[name], nil }
	v.Freeze = func(dir, device string) error {
		s.steps = append(s.steps, "freeze")
		if s.fail["freeze"] {
			return errors.New("freeze refused")
		}
		if device != "/dev/mapper/"+filepath.Base(device) || !s.opened[filepath.Base(device)] {
			t.Fatalf("freeze of %s on %s", device, dir)
		}
		s.frozen[dir] = true
		return nil
	}
	v.Thaw = func(dir, device string) error {
		s.steps = append(s.steps, "thaw")
		if s.suspended[filepath.Base(device)] {
			t.Fatal("thawed while suspended: the super block write would wait on the device")
		}
		if s.fail["thaw"] {
			return errors.New("thaw refused")
		}
		delete(s.frozen, dir)
		return nil
	}
	v.DropCaches = func() error {
		s.steps = append(s.steps, "drop")
		if s.fail["drop"] {
			return errors.New("drop refused")
		}
		return nil
	}
	v.Sync = func() { s.steps = append(s.steps, "sync") }
	return v, s
}

func (s *suspension) run(ctx context.Context, keys [][]byte, name string, args ...string) error {
	if name != "cryptsetup" || args[0] != "luksSuspend" && args[0] != "luksResume" {
		return s.fake.run(ctx, keys, name, args...)
	}
	s.runs = append(s.runs, name+" "+args[0])
	s.steps = append(s.steps, args[0])
	mapper := args[len(args)-1]
	if !s.opened[mapper] {
		return errors.New("not active")
	}
	switch args[0] {
	case "luksSuspend":
		if len(keys) != 0 {
			s.t.Fatal("luksSuspend given a key")
		}
		if s.fail["luksSuspend"] {
			if s.suspendLeaves {
				s.suspended[mapper] = true
			}
			return errors.New("suspend refused")
		}
		s.suspended[mapper] = true
	case "luksResume":
		if !s.suspended[mapper] {
			return errors.New("not suspended")
		}
		if s.fail["luksResume"] {
			return errors.New("resume refused")
		}
		if !slices.Contains(args, "--key-file") || slices.Contains(args, string(keys[0])) {
			s.t.Fatalf("the key not given on the input: %v", args)
		}
		if !slices.Contains(args, "--disable-external-tokens") {
			s.t.Fatalf("a token may answer instead of the key: %v", args)
		}
		image := filepath.Join(s.images, strings.TrimPrefix(mapper, "osixia-atoll-vault-")+".luks")
		slots := s.formats[image+".new"]
		if v, ok := slots[slotOf(args)]; !ok || len(keys) != 1 || v != string(keys[0]) {
			return errWrongSecret
		}
		delete(s.suspended, mapper)
	}
	return nil
}

func doKey(t *testing.T, v *Vaults, op vaultv1.Operation, secret, recovery string) *vaultv1.Response {
	t.Helper()
	r, _ := v.Do(context.Background(), &vaultv1.Request{Operation: op, Uid: testUID, Person: "p1", Secret: []byte(secret), Recovery: []byte(recovery)})
	return r
}

func TestSuspendThenResume(t *testing.T) {
	v, s := newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	r := do(t, v, vaultv1.Operation_OPERATION_SUSPEND, "")
	if r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Suspended || !r.Open {
		t.Fatalf("suspend: %v", r)
	}
	if want := []string{"sync", "freeze", "luksSuspend", "drop"}; !slices.Equal(s.steps, want) {
		t.Fatalf("steps %v, want %v", s.steps, want)
	}
	// Suspended already: nothing again.
	s.steps = nil
	if r := do(t, v, vaultv1.Operation_OPERATION_SUSPEND, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || len(s.steps) != 0 {
		t.Fatalf("suspend again: %v %v", r, s.steps)
	}
	// A wrong code, the recovery key as the secret, the secret as the
	// recovery key: told wrong, nothing given back.
	for _, k := range [][2]string{{"wrong", ""}, {"RECOVERY", ""}, {"", "secret"}, {"", "wrong"}} {
		if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, k[0], k[1]); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET || !r.Suspended {
			t.Fatalf("resume by %q: %v", k, r)
		}
	}
	if !s.frozen[v.space("p1")] {
		t.Fatal("thawed by a wrong code")
	}
	s.steps = nil
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "secret", ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || r.Suspended || !r.Open {
		t.Fatalf("resume: %v", r)
	}
	if want := []string{"luksResume", "thaw"}; !slices.Equal(s.steps, want) || s.frozen[v.space("p1")] {
		t.Fatalf("steps %v, want %v", s.steps, want)
	}
}

// The key that resumes is the one that opens in the mode of the person:
// that of the secret (a long code, or the value a PIN or a security key
// gives osixia-atoll-agent), on its slot or its spare, or the recovery key.
func TestResumeByEachKey(t *testing.T) {
	for _, c := range []struct {
		name, secret, recovery string
		spare                  bool
	}{
		{name: "secret", secret: "secret"},
		{name: "spare secret", secret: "changed", spare: true},
		{name: "recovery key", recovery: "RECOVERY"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, s := newSuspension(t)
			do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
			if c.spare {
				s.formats[filepath.Join(v.Images, "p1.luks.new")]["2"] = "changed"
			}
			do(t, v, vaultv1.Operation_OPERATION_SUSPEND, "")
			if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, c.secret, c.recovery); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || r.Suspended {
				t.Fatalf("resume: %v", r)
			}
		})
	}
	v, _ := newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	do(t, v, vaultv1.Operation_OPERATION_SUSPEND, "")
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "secret", "RECOVERY"); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || !r.Suspended {
		t.Fatalf("both keys: %v", r)
	}
}

// Not suspended (the preparation not ended), RESUME checks the key as
// VERIFY does, and thaws a file system left frozen.
func TestResumeNotSuspended(t *testing.T) {
	v, s := newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "wrong", ""); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET {
		t.Fatalf("wrong: %v", r)
	}
	s.frozen[v.space("p1")] = true
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "secret", ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || s.frozen[v.space("p1")] {
		t.Fatalf("right: %v %v", r, s.frozen)
	}
	if slices.Contains(s.runs, "cryptsetup luksResume") {
		t.Fatal("luksResume of a vault not suspended")
	}
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "secret", ""); r.Outcome != vaultv1.Outcome_OUTCOME_BUSY {
		t.Fatalf("closed: %v", r)
	}
}

func TestSuspendFailures(t *testing.T) {
	// The freeze refused: nothing suspended.
	v, s := newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	s.fail["freeze"] = true
	if r := doKey(t, v, vaultv1.Operation_OPERATION_SUSPEND, "", ""); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || r.Suspended || slices.Contains(s.steps, "luksSuspend") {
		t.Fatalf("freeze refused: %v %v", r, s.steps)
	}
	// Frozen, the key not wiped: thawed again.
	v, s = newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	s.fail["luksSuspend"] = true
	if r := doKey(t, v, vaultv1.Operation_OPERATION_SUSPEND, "", ""); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || r.Suspended || s.frozen[v.space("p1")] {
		t.Fatalf("suspend refused: %v %v", r, s.frozen)
	}
	// luksSuspend failing but the device suspended all the same: never
	// thawed, told suspended.
	v, s = newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	s.fail["luksSuspend"], s.suspendLeaves = true, true
	if r := doKey(t, v, vaultv1.Operation_OPERATION_SUSPEND, "", ""); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || !r.Suspended || slices.Contains(s.steps, "thaw") {
		t.Fatalf("left suspended: %v %v", r, s.steps)
	}
	// The cache not dropped: the key is wiped all the same.
	v, s = newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	s.fail["drop"] = true
	if r, err := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_SUSPEND, Uid: testUID, Person: "p1"}); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Suspended || err == nil {
		t.Fatalf("cache kept: %v %v", r, err)
	}
	// Not open, or without vault.
	v, _ = newSuspension(t)
	if r := doKey(t, v, vaultv1.Operation_OPERATION_SUSPEND, "", ""); r.Outcome != vaultv1.Outcome_OUTCOME_MISSING {
		t.Fatalf("without vault: %v", r)
	}
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r := doKey(t, v, vaultv1.Operation_OPERATION_SUSPEND, "", ""); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("closed: %v", r)
	}
	// Without the means (a Vaults that does not set them): refused.
	v, _ = newFake(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	if r := doKey(t, v, vaultv1.Operation_OPERATION_SUSPEND, "", ""); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("without the means: %v", r)
	}
}

func TestResumeFailures(t *testing.T) {
	// luksResume failing otherwise than by the key: still suspended.
	v, s := newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	do(t, v, vaultv1.Operation_OPERATION_SUSPEND, "")
	s.fail["luksResume"] = true
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "secret", ""); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || !r.Suspended {
		t.Fatalf("resume refused: %v", r)
	}
	// The key given back, the thaw refused: told, and done by the next
	// try, the key checked again.
	s.fail["luksResume"], s.fail["thaw"] = false, true
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "secret", ""); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || r.Suspended || !s.frozen[v.space("p1")] {
		t.Fatalf("thaw refused: %v", r)
	}
	s.fail["thaw"] = false
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "wrong", ""); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET || !s.frozen[v.space("p1")] {
		t.Fatalf("wrong after: %v", r)
	}
	if r := doKey(t, v, vaultv1.Operation_OPERATION_RESUME, "secret", ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || s.frozen[v.space("p1")] {
		t.Fatalf("thawed after: %v", r)
	}
}

// A suspended vault is never closed, removed, opened again nor recovered:
// all would wait on its device. Its state, its token and the check of its
// secret, read from the header alone, still answer.
func TestSuspendedRefuses(t *testing.T) {
	v, s := newSuspension(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	do(t, v, vaultv1.Operation_OPERATION_SUSPEND, "")
	for _, op := range []vaultv1.Operation{
		vaultv1.Operation_OPERATION_CLOSE, vaultv1.Operation_OPERATION_OPEN,
		vaultv1.Operation_OPERATION_RECOVER, vaultv1.Operation_OPERATION_CHANGE, vaultv1.Operation_OPERATION_RESEAL,
		vaultv1.Operation_OPERATION_ERASE_PERSON, vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE,
		vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES,
	} {
		runs := len(s.runs)
		r, _ := v.Do(context.Background(), &vaultv1.Request{Operation: op, Uid: testUID, Person: "p1", Secret: []byte("secret"), NewSecret: []byte("n"), Recovery: []byte("RECOVERY"), NewRecovery: []byte("R2")})
		if r.Outcome != vaultv1.Outcome_OUTCOME_BUSY || !r.Suspended || !r.Open || len(s.runs) != runs {
			t.Fatalf("%s: %v %v", op, r, s.runs[runs:])
		}
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_VERIFY, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Suspended {
		t.Fatalf("verify: %v", r)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_STATE, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Suspended {
		t.Fatalf("state: %v", r)
	}
	// The work of the service on a space checks the persons it works on.
	if !v.RefusedWhileSuspended(&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP}, []string{"p1"}) {
		t.Fatal("backup on a suspended space admitted")
	}
	if v.RefusedWhileSuspended(&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP}, []string{"p2"}) {
		t.Fatal("backup on another space refused")
	}
}

// The freeze reaches only the file system of the vault: never the one
// around its space, were the vault not mounted there.
func TestFreezeOnlyTheVault(t *testing.T) {
	dir := t.TempDir()
	for _, dev := range []string{"/dev/null", filepath.Join(dir, "missing")} {
		if err := freeze(dir, dev); err == nil {
			t.Fatalf("frozen through %s", dev)
		}
		if err := thaw(dir, dev); err == nil {
			t.Fatalf("thawed through %s", dev)
		}
	}
	if ok, err := suspended("osixia-atoll-vault-none-in-tests"); ok || err != nil {
		t.Fatalf("missing device: %v %v", ok, err)
	}
}
