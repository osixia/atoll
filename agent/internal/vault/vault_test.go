package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"golang.org/x/sys/unix"
)

// fake stands for cryptsetup, mkfs and the mounts: an image formatted with
// a secret opens with it alone.
type fake struct {
	t       *testing.T
	formats map[string]map[string]string // image: key of each slot
	opened  map[string]bool              // mapper names
	mounts  map[string]bool
	busy    bool
	runs    []string
	tokens  map[string][]byte // image: its token, as cryptsetup keeps it
}

func newFake(t *testing.T) (*Vaults, *fake) {
	dir := t.TempDir()
	f := &fake{t: t, formats: map[string]map[string]string{}, opened: map[string]bool{}, mounts: map[string]bool{}, tokens: map[string][]byte{}}
	v := &Vaults{
		Images: filepath.Join(dir, "vaults"), Spaces: filepath.Join(dir, "spaces"),
		Run: f.run,
		Export: func(_ context.Context, image string) ([]byte, error) {
			if t, ok := f.tokens[image]; ok {
				return t, nil
			}
			return f.tokens[image+".new"], nil
		},
		Mounted: func(dir string) (bool, error) { return f.mounts[dir], nil },
		Mount: func(device, dir string) error {
			if !f.opened[filepath.Base(device)] {
				return errors.New("not opened")
			}
			f.mounts[dir] = true
			return nil
		},
		Unmount: func(dir string) error {
			if f.busy {
				return unix.EBUSY
			}
			delete(f.mounts, dir)
			return nil
		},
		Room:   func(string) (uint64, uint64, error) { return 100 << 30, 200 << 30, nil },
		Lookup: func(uint32) (uint32, error) { return uint32(os.Getgid()), nil },
		Owner:  uint32(os.Getuid()),
		Opened: func(name string) bool { return f.opened[name] },
	}
	return v, f
}

// testUID is the account of the person in the tests: the one that runs
// them, which may give a space to itself, whatever its number.
var (
	testUID     = uint32(os.Getuid())
	testAccount = strconv.Itoa(os.Getuid())
)

// slotOf is the value of --key-slot in args.
func slotOf(args []string) string {
	if i := slices.Index(args, "--key-slot"); i >= 0 {
		return args[i+1]
	}
	return ""
}

func (f *fake) run(_ context.Context, keys [][]byte, name string, args ...string) error {
	f.runs = append(f.runs, name+" "+args[0])
	key := func(i int) string {
		if i < len(keys) {
			return string(keys[i])
		}
		return ""
	}
	// slots finds the slots of an image, renamed after its creation.
	slots := func(image string) map[string]string {
		if s, ok := f.formats[image]; ok {
			return s
		}
		return f.formats[strings.TrimSuffix(image, ".new")+".new"]
	}
	opens := func(slots map[string]string, k string, except string) bool {
		for slot, v := range slots {
			if slot != except && v == k {
				return true
			}
		}
		return false
	}
	switch {
	case name == "cryptsetup" && args[0] == "token" && args[1] == "remove":
		image := strings.TrimSuffix(args[len(args)-1], ".new")
		if _, ok := f.tokens[image]; !ok {
			return errors.New("token not in use")
		}
		delete(f.tokens, image)
	case name == "cryptsetup" && args[0] == "token":
		f.tokens[strings.TrimSuffix(args[len(args)-1], ".new")] = []byte(key(0))
	case name == "cryptsetup" && args[0] == "luksFormat":
		f.formats[args[len(args)-1]] = map[string]string{slotOf(args): key(0)}
	case name == "cryptsetup" && args[0] == "luksAddKey":
		s := slots(args[len(args)-1])
		slot := slotOf(args)
		// With --new-key-slot, --key-slot is the slot that opens alone.
		if i := slices.Index(args, "--new-key-slot"); i >= 0 {
			if v, ok := s[slot]; !ok || v != key(0) {
				return errWrongSecret
			}
			slot = args[i+1]
		} else if !opens(s, key(0), "") {
			return errWrongSecret
		}
		if _, used := s[slot]; used {
			return errors.New("slot in use")
		}
		s[slot] = key(1)
	case name == "cryptsetup" && args[0] == "luksKillSlot":
		// In batch mode, without a key: never its last slot, which the
		// service must not ask.
		s := slots(args[len(args)-2])
		slot := args[len(args)-1]
		if _, ok := s[slot]; !ok {
			return errors.New("slot not in use")
		}
		if len(s) == 1 {
			f.t.Fatal("the last key slot killed")
		}
		delete(s, slot)
	case name == "cryptsetup" && args[0] == "open" && !slices.Contains(args, "--disable-external-tokens"):
		f.t.Fatalf("a token may answer instead of the key: %v", args)
	case name == "cryptsetup" && args[0] == "open" && slices.Contains(args, "--test-passphrase"):
		if v, ok := slots(args[len(args)-1])[slotOf(args)]; !ok || v != key(0) {
			return errWrongSecret
		}
	case name == "cryptsetup" && args[0] == "open":
		image, name := args[len(args)-2], args[len(args)-1]
		s := slots(image)
		if v, ok := s[slotOf(args)]; !ok || v != key(0) {
			return errWrongSecret
		}
		f.opened[name] = true
	case name == "cryptsetup" && args[0] == "close":
		delete(f.opened, args[1])
	}
	return nil
}

func do(t *testing.T, v *Vaults, op vaultv1.Operation, secret string) *vaultv1.Response {
	t.Helper()
	r, err := v.Do(context.Background(), &vaultv1.Request{Operation: op, Uid: testUID, Person: "p1", Secret: []byte(secret), Recovery: []byte("RECOVERY")})
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return r
}

func TestCreateOpenClose(t *testing.T) {
	v, f := newFake(t)
	if r := do(t, v, vaultv1.Operation_OPERATION_STATE, ""); r.Exists || r.Open {
		t.Fatalf("state before: %v", r)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_MISSING {
		t.Fatalf("open without vault: %v", r)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Exists || !r.Open {
		t.Fatalf("create: %v", r)
	}
	info, err := os.Lstat(filepath.Join(v.Images, "p1.luks"))
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != 80<<30 {
		t.Fatalf("image: %v %v", info, err)
	}
	if _, err := os.Lstat(filepath.Join(v.Images, "p1.luks.new")); err == nil {
		t.Fatal("the partial image stayed")
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_CREATE, "other"); r.Outcome != vaultv1.Outcome_OUTCOME_EXISTS {
		t.Fatalf("second create: %v", r)
	}
	f.busy = true
	if r := do(t, v, vaultv1.Operation_OPERATION_CLOSE, ""); r.Outcome != vaultv1.Outcome_OUTCOME_BUSY || !r.Open {
		t.Fatalf("close busy: %v", r)
	}
	f.busy = false
	if r := do(t, v, vaultv1.Operation_OPERATION_CLOSE, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || r.Open || len(f.opened) != 0 {
		t.Fatalf("close: %v %v", r, f.opened)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "wrong"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET || r.Open {
		t.Fatalf("wrong secret: %v", r)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Open {
		t.Fatalf("open: %v", r)
	}
}

// Opened but not mounted, after an interruption, the secret is asked again.
func TestOpenChecksAgain(t *testing.T) {
	v, f := newFake(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	delete(f.mounts, v.space("p1"))
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "wrong"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET || r.Open || len(f.opened) != 0 {
		t.Fatalf("open: %v %v", r, f.opened)
	}
}

func TestCreateRefuses(t *testing.T) {
	v, f := newFake(t)
	v.Room = func(string) (uint64, uint64, error) { return 11 << 30, 100 << 30, nil }
	if r := do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_NO_ROOM || r.Exists {
		t.Fatalf("no room: %v", r)
	}
	// A link in place of the image is not followed.
	v, _ = newFake(t)
	os.MkdirAll(v.Images, 0o700)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, nil, 0o600)
	os.Symlink(target, filepath.Join(v.Images, "p1.luks.new"))
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	if info, _ := os.Stat(target); info.Size() != 0 {
		t.Fatal("the link was followed")
	}
	// A failure removes what was made.
	v, f = newFake(t)
	v.Mount = func(string, string) error { return errors.New("no") }
	if r, _ := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE, Uid: testUID, Person: "p1", Secret: []byte("s"), Recovery: []byte("r")}); r.Outcome != vaultv1.Outcome_OUTCOME_FAILED || r.Exists {
		t.Fatalf("failed create: %v", r)
	}
	entries, _ := os.ReadDir(v.Images)
	if len(entries) != 0 || len(f.opened) != 0 || !slices.Contains(f.runs, "cryptsetup close") {
		t.Fatalf("left: %v %v %v", entries, f.opened, f.runs)
	}
	for _, uid := range []uint32{0, 1 << 31} {
		if r, err := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Uid: uid, Person: "p1"}); err == nil || r.Outcome != vaultv1.Outcome_OUTCOME_FAILED {
			t.Fatalf("account %d: %v", uid, r)
		}
	}
	if _, err := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_OPEN, Uid: testUID, Person: "p1", Secret: []byte(strings.Repeat("a", MaxSecret+1))}); err == nil {
		t.Fatal("long secret accepted")
	}
}

// The recovery key opens on its own slot alone, never as the secret, and
// once: the vault then opens with the new secret and the new recovery key,
// no longer with the former ones.
func TestRecover(t *testing.T) {
	v, f := newFake(t)
	recover := func(recovery, secret, newRecovery string) *vaultv1.Response {
		t.Helper()
		r, _ := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RECOVER, Uid: testUID, Person: "p1",
			Recovery: []byte(recovery), NewSecret: []byte(secret), NewRecovery: []byte(newRecovery)})
		return r
	}
	if r := recover("RECOVERY", "new", "RECOVERY2"); r.Outcome != vaultv1.Outcome_OUTCOME_MISSING {
		t.Fatalf("without vault: %v", r)
	}
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	image := filepath.Join(v.Images, "p1.luks.new")
	// Open, the computer locked: checked without closing it, and kept.
	if r := recover("secret", "new", "RECOVERY2"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET || !r.Open {
		t.Fatalf("open, secret as the recovery key: %v", r)
	}
	f.formats[image]["2"] = "interrupted"
	runs := len(f.runs)
	if r := recover("RECOVERY", "open-new", "RECOVERY-OPEN"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Open {
		t.Fatalf("open: %v", r)
	}
	for _, run := range f.runs[runs:] {
		if run == "cryptsetup close" {
			t.Fatalf("open vault closed: %v", f.runs[runs:])
		}
	}
	if got := f.formats[image]; len(got) != 2 || got["0"] != "open-new" || got["1"] != "RECOVERY-OPEN" {
		t.Fatalf("slots, open: %v", got)
	}
	if !f.opened["osixia-atoll-vault-p1"] || len(f.mounts) == 0 {
		t.Fatal("open vault no longer open")
	}
	// Back to the start of what follows.
	f.formats[image] = map[string]string{"0": "secret", "1": "RECOVERY"}
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "RECOVERY"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET {
		t.Fatalf("recovery key as the secret: %v", r)
	}
	if r := recover("secret", "new", "RECOVERY2"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET || r.Open {
		t.Fatalf("secret as the recovery key: %v", r)
	}
	if r := recover("RECOVERY", "new", "RECOVERY2"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || !r.Open {
		t.Fatalf("recover: %v", r)
	}
	if got := f.formats[filepath.Join(v.Images, "p1.luks.new")]; len(got) != 2 || got["0"] != "new" || got["1"] != "RECOVERY2" {
		t.Fatalf("slots: %v", got)
	}
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r := recover("RECOVERY", "other", "RECOVERY3"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET {
		t.Fatalf("former recovery key: %v", r)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET {
		t.Fatalf("former secret: %v", r)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "new"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("new secret: %v", r)
	}
	// Interrupted after the former secret went: the former recovery key
	// still opens, and the recovery ends.
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	delete(f.formats[filepath.Join(v.Images, "p1.luks.new")], "0")
	if r := recover("RECOVERY2", "again", "RECOVERY4"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("recover after a cut: %v", r)
	}
	// A vault is never made without its recovery key.
	v, _ = newFake(t)
	if r, err := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE, Uid: testUID, Person: "p1", Secret: []byte("s")}); err == nil || r.Exists {
		t.Fatalf("create without recovery key: %v", r)
	}
}

func TestSize(t *testing.T) {
	for _, c := range []struct {
		free, whole, size uint64
		ok                bool
	}{
		{100 << 30, 200 << 30, 80 << 30, true},
		{100 << 30, 50 << 30, 90 << 30, true},
		{12<<30 - 1, 50 << 30, 0, false},
		{12 << 30, 50 << 30, 2 << 30, true},
		{12<<30 + 12345, 50 << 30, 2 << 30, true},
	} {
		if size, ok := Size(c.free, c.whole); size != c.size || ok != c.ok {
			t.Errorf("Size(%d, %d) = %d %v", c.free, c.whole, size, ok)
		}
	}
}

func TestUnescape(t *testing.T) {
	if got := unescape(`/a\040b\\c`); got != `/a b\\c` {
		t.Fatal(got)
	}
}

// A person that is not one of osixia-atoll-agent's names is refused, whatever the
// account.
func TestPersonRefused(t *testing.T) {
	for _, person := range []string{"", "../x", "P1", "a/b", strings.Repeat("a", 33), "osixia-atoll"} {
		if validPerson(person) {
			t.Fatalf("%q accepted", person)
		}
	}
	if !validPerson("p1") || !validPerson("0123456789abcdef") {
		t.Fatal("valid person refused")
	}
}

// The secret changes, the vault open, once the current one is checked on
// the slots of the secret alone; the recovery key stays. Interrupted with
// the new secret in the spare slot alone, it opens, and a change ends.
func TestChange(t *testing.T) {
	v, f := newFake(t)
	change := func(current, secret string) *vaultv1.Response {
		t.Helper()
		r, err := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Uid: testUID, Person: "p1", Secret: []byte(current), NewSecret: []byte(secret)})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	if r := change("RECOVERY", "new"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET {
		t.Fatalf("recovery key as the current secret: %v", r)
	}
	if r := change("wrong", "new"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET {
		t.Fatalf("a wrong secret: %v", r)
	}
	if r := change("secret", "new"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("change: %v", r)
	}
	slots := f.formats[filepath.Join(v.Images, "p1.luks.new")]
	if len(slots) != 2 || slots["0"] != "new" || slots["1"] != "RECOVERY" {
		t.Fatalf("slots: %v", slots)
	}
	// Cut with the new secret in the spare slot alone.
	delete(slots, "0")
	slots["2"] = "newer"
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, "newer"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("the secret in the spare slot: %v", r)
	}
	if r := change("newer", "last"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || len(slots) != 2 || slots["0"] != "last" {
		t.Fatalf("change from the spare slot: %v %v", r, slots)
	}
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r := change("last", "other"); r.Outcome != vaultv1.Outcome_OUTCOME_BUSY {
		t.Fatalf("closed: %v", r)
	}
}

// The recovery key encrypted for the administrator goes in the header at
// the creation, is read without opening the vault, and is replaced at a
// recovery; without one, none.
func TestRecoveryToken(t *testing.T) {
	v, _ := newFake(t)
	ctx := context.Background()
	token := func() *vaultv1.Response {
		t.Helper()
		r, err := v.Do(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: testUID, Person: "p1"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := token(); r.Outcome != vaultv1.Outcome_OUTCOME_MISSING {
		t.Fatalf("without vault: %v", r)
	}
	if r, err := v.Do(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE, Uid: testUID, Person: "p1", Secret: []byte("secret"), Recovery: []byte("RANDOM KEY"), Token: []byte("sealed for the administrator")}); err != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("create: %v %v", r, err)
	}
	if r := token(); string(r.Token) != "sealed for the administrator" {
		t.Fatalf("token: %v", r)
	}
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r, err := v.Do(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RECOVER, Uid: testUID, Person: "p1", Recovery: []byte("RANDOM KEY"), NewSecret: []byte("new"), NewRecovery: []byte("RANDOM KEY 2"), Token: []byte("sealed again")}); err != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("recover: %v %v", r, err)
	}
	if r := token(); string(r.Token) != "sealed again" {
		t.Fatalf("token after the recovery: %v", r)
	}
}

// The token is read without making anything: no directory of the vaults
// nor of the space of a person whose vault is not there or not open.
func TestRecoveryTokenReadsOnly(t *testing.T) {
	v, _ := newFake(t)
	ctx := context.Background()
	token := func(person string) *vaultv1.Response {
		t.Helper()
		r, err := v.Do(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: testUID, Person: person})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := token("p2"); r.Outcome != vaultv1.Outcome_OUTCOME_MISSING {
		t.Fatalf("without any vault: %v", r)
	}
	for _, dir := range []string{v.Images, v.Spaces} {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s made by the token: %v", dir, err)
		}
	}
	if r, err := v.Do(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE, Uid: testUID, Person: "p1", Secret: []byte("secret"), Recovery: []byte("RANDOM KEY"), Token: []byte("sealed")}); err != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("create: %v %v", r, err)
	}
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if err := os.Remove(v.space("p1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(v.Images, 0o750); err != nil {
		t.Fatal(err)
	}
	if r := token("p1"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || string(r.Token) != "sealed" {
		t.Fatalf("token of a closed vault: %v", r)
	}
	if r := token("p2"); r.Outcome != vaultv1.Outcome_OUTCOME_MISSING {
		t.Fatalf("token of no vault: %v", r)
	}
	for _, person := range []string{"p1", "p2"} {
		if _, err := os.Lstat(v.space(person)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("space of %s made by the token: %v", person, err)
		}
	}
	if info, err := os.Stat(v.Images); err != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("directory of the vaults changed by the token: %v %v", info, err)
	}
}

// The recovery lock made again: the secret checked on its slots alone, the
// recovery key replaced, the token too; the former recovery key no longer
// opens.
func TestReseal(t *testing.T) {
	v, f := newFake(t)
	ctx := context.Background()
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	reseal := func(secret string) *vaultv1.Response {
		t.Helper()
		r, err := v.Do(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RESEAL, Uid: testUID, Person: "p1", Secret: []byte(secret), NewRecovery: []byte("LONG KEY"), Token: []byte("sealed"), TokenKey: "print"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := reseal("RECOVERY"); r.Outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET {
		t.Fatalf("the recovery key as the secret: %v", r)
	}
	if r := reseal("secret"); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("reseal: %v", r)
	}
	slots := f.formats[filepath.Join(v.Images, "p1.luks.new")]
	if len(slots) != 2 || slots["0"] != "secret" || slots["1"] != "LONG KEY" {
		t.Fatalf("slots: %v", slots)
	}
	r, err := v.Do(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: testUID, Person: "p1"})
	if err != nil || string(r.Token) != "sealed" || r.TokenKey != "print" {
		t.Fatalf("token: %v %v", r, err)
	}
}

func TestVerifyOpenVaultDoesNotAcceptRecoveryOrChangeSlots(t *testing.T) {
	v, f := newFake(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	slots := f.formats[filepath.Join(v.Images, "p1.luks.new")]
	for _, code := range []string{"wrong", "RECOVERY", "secret"} {
		r := do(t, v, vaultv1.Operation_OPERATION_VERIFY, code)
		want := vaultv1.Outcome_OUTCOME_WRONG_SECRET
		if code == "secret" {
			want = vaultv1.Outcome_OUTCOME_DONE
		}
		if r.Outcome != want || !r.Open {
			t.Fatalf("verify %s: %v", code, r)
		}
		if len(slots) != 2 || slots["0"] != "secret" || slots["1"] != "RECOVERY" {
			t.Fatalf("altered slots: %v", slots)
		}
	}
	do(t, v, vaultv1.Operation_OPERATION_CLOSE, "")
	if r := do(t, v, vaultv1.Operation_OPERATION_VERIFY, "secret"); r.Outcome != vaultv1.Outcome_OUTCOME_BUSY || r.Open {
		t.Fatalf("closed: %v", r)
	}
}

// An open vault takes no other secret than its own: OUTCOME_DONE would have
// the agent forget the wrong tries.
func TestOpenVaultAlreadyOpenChecksSecret(t *testing.T) {
	v, _ := newFake(t)
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	for code, want := range map[string]vaultv1.Outcome{
		"":         vaultv1.Outcome_OUTCOME_WRONG_SECRET,
		"wrong":    vaultv1.Outcome_OUTCOME_WRONG_SECRET,
		"RECOVERY": vaultv1.Outcome_OUTCOME_WRONG_SECRET,
		"secret":   vaultv1.Outcome_OUTCOME_DONE,
	} {
		if r := do(t, v, vaultv1.Operation_OPERATION_OPEN, code); r.Outcome != want || !r.Open {
			t.Errorf("open %q: %v, want %v, still open", code, r, want)
		}
	}
}

func TestErasePersonRemovesOnlyFixedSubject(t *testing.T) {
	v, f := newFake(t)
	v.ExportClear = t.TempDir()
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	clear := filepath.Join(v.ExportClear, testAccount)
	for _, id := range []string{"p1", "p2"} {
		os.MkdirAll(filepath.Join(clear, id), 0700)
		os.WriteFile(filepath.Join(clear, id, "document"), []byte(id), 0600)
	}
	os.WriteFile(filepath.Join(v.Images, "p2.luks"), []byte("other"), 0600)
	f.busy = true
	if r := do(t, v, vaultv1.Operation_OPERATION_ERASE_PERSON, ""); r.Outcome != vaultv1.Outcome_OUTCOME_BUSY {
		t.Fatalf("busy: %v", r)
	}
	if _, err := os.Stat(filepath.Join(clear, "p1", "document")); err != nil {
		t.Fatal("busy deletion changed data")
	}
	f.busy = false
	if r := do(t, v, vaultv1.Operation_OPERATION_ERASE_PERSON, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || r.Exists || r.Open {
		t.Fatalf("erase: %v", r)
	}
	for _, path := range []string{filepath.Join(clear, "p2", "document"), filepath.Join(v.Images, "p2.luks")} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("other person touched", err)
		}
	}
	if _, err := os.Stat(filepath.Join(clear, "p1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("clear space remains")
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_ERASE_PERSON, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("replay: %v", r)
	}
}

// The home of an account is removed, never following a link out of it;
// then the directory of the account, whole; each replayed without error.
func TestRemoveHomeAndAccountDirectory(t *testing.T) {
	v, _ := newFake(t)
	v.ExportClear = t.TempDir()
	account := filepath.Join(v.ExportClear, testAccount)
	outside := filepath.Join(t.TempDir(), "kept")
	os.MkdirAll(filepath.Join(account, "home", ".config"), 0700)
	os.WriteFile(outside, []byte("kept"), 0600)
	os.Symlink(outside, filepath.Join(account, "home", "link"))
	os.MkdirAll(filepath.Join(account, "p1"), 0700)
	for range 2 {
		if r := do(t, v, vaultv1.Operation_OPERATION_REMOVE_HOME, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
			t.Fatalf("remove home: %v", r)
		}
	}
	if _, err := os.Stat(filepath.Join(account, "home")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("home remains")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("link followed", err)
	}
	if _, err := os.Stat(filepath.Join(account, "p1")); err != nil {
		t.Fatal("more than the home removed", err)
	}
	for range 2 {
		if r := do(t, v, vaultv1.Operation_OPERATION_REMOVE_ACCOUNT_DIRECTORY, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
			t.Fatalf("remove account directory: %v", r)
		}
	}
	if _, err := os.Stat(account); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("account directory remains")
	}
}

func TestUnreadableImageIsNotAnAbsentVault(t *testing.T) {
	v, _ := newFake(t)
	if err := os.MkdirAll(v.image("p1"), 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := v.Do(context.Background(), &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Uid: testUID, Person: "p1"})
	if err == nil || r.Outcome != vaultv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("invalid image: %v, %v", r, err)
	}
}
