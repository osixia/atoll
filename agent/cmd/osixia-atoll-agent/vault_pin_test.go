package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/tpmseal"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// fakeTPM seals in memory: its objects are the data and the authorization,
// both behind a random name; the real exchanges are tested on swtpm
// (internal/tpmseal).
type fakeTPM struct {
	protected bool
	lockout   bool
	objects   map[string]struct{ data, auth []byte }
}

func (f *fakeTPM) Seal(data, auth []byte) ([]byte, []byte, error) {
	name := make([]byte, 16)
	rand.Read(name)
	if f.objects == nil {
		f.objects = map[string]struct{ data, auth []byte }{}
	}
	f.objects[string(name)+"/0"] = struct{ data, auth []byte }{bytes.Clone(data), bytes.Clone(auth)}
	return name, []byte("0"), nil
}

func (f *fakeTPM) Unseal(public, private, auth []byte) ([]byte, error) {
	if f.lockout {
		return nil, tpmseal.ErrLockout
	}
	o, ok := f.objects[string(public)+"/"+string(private)]
	if !ok {
		return nil, errors.New("not loaded")
	}
	if !bytes.Equal(o.auth, auth) {
		return nil, tpmseal.ErrAuth
	}
	return bytes.Clone(o.data), nil
}

func (f *fakeTPM) Lockout() (tpmseal.Lockout, error) {
	return tpmseal.Lockout{Protected: f.protected, MaxTries: 10, Interval: 600}, nil
}

// pinVaults is testVaults with a TPM whose tries are protected, and what the
// vault was given as its secret.
func pinVaults(t *testing.T) (*vaults, *fakeTPM, *string) {
	v, _, _ := testVaults(t)
	tpm := &fakeTPM{protected: true}
	v.pins = openPins(filepath.Join(t.TempDir(), "vault-pins.json"), tpm)
	given := ""
	call := v.call
	v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_CREATE {
			given = string(r.Secret)
		}
		if r.Operation == vaultv1.Operation_OPERATION_RECOVER || r.Operation == vaultv1.Operation_OPERATION_CHANGE {
			given = string(r.NewSecret)
		}
		return call(ctx, r)
	}
	return v, tpm, &given
}

func TestVaultPIN(t *testing.T) {
	v, _, given := pinVaults(t)
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "", false); !errors.Is(err, errVaultEmpty) {
		t.Fatalf("empty PIN: %v", err)
	}
	if err := v.Create(ctx, "1111", false); err != nil {
		t.Fatalf("a PIN of one figure: %v", err)
	}
	if !v.pins.Has("p1") || len(*given) != 2*vaultKeyLen {
		t.Fatalf("the vault got %q, not a key sealed by the TPM", *given)
	}
	if err := v.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := v.Open(ctx, "2222"); !errors.Is(err, errVaultWrong) || v.refused != 1 {
		t.Fatalf("wrong PIN: %v, %d refused", err, v.refused)
	}
	if err := v.Open(ctx, "1111"); err != nil || v.refused != 0 {
		t.Fatalf("right PIN: %v, %d refused", err, v.refused)
	}
	key := *given
	if err := v.Change(ctx, "1111", "2345", false); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := v.Open(ctx, "1111"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("former PIN: %v", err)
	}
	if err := v.Open(ctx, "2345"); err != nil {
		t.Fatalf("new PIN: %v", err)
	}
	if *given == key || len(*given) != 2*vaultKeyLen || v.pins.Sealed("p1") != 1 {
		t.Fatalf("a change of PIN kept the key of the vault, or two keys: %d", v.pins.Sealed("p1"))
	}
}

// A change of PIN draws a new key of the vault (ARCHITECTURE.md 6.3): a
// copy of the file from before, with the former PIN, opens nothing.
func TestVaultPINChangeFormerCopy(t *testing.T) {
	v, tpm, _ := pinVaults(t)
	ctx := context.Background()
	v.RecoveryCode()
	if err := v.Create(ctx, "1111", false); err != nil {
		t.Fatal(err)
	}
	former, err := os.ReadFile(v.pins.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Change(ctx, "1111", "2345", false); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	path := filepath.Join(t.TempDir(), "vault-pins.json")
	if err := os.WriteFile(path, former, 0o600); err != nil {
		t.Fatal(err)
	}
	v.pins = openPins(path, tpm)
	if err := v.Open(ctx, "1111"); err == nil || v.State(ctx).Open {
		t.Fatal("the former PIN and a copy of the file from before opened the vault")
	}
}

// A change of PIN cut at each step: the former PIN or the new one opens,
// never none, the other refused as a wrong code; the next opening keeps
// the key that opens.
func TestVaultPINChangeInterrupted(t *testing.T) {
	for _, c := range []struct {
		name string
		// taken: the vault took the new key before the cut.
		taken          bool
		opens, refused string
	}{
		{name: "before the vault", taken: false, opens: "1111", refused: "2345"},
		{name: "after the vault", taken: true, opens: "2345", refused: "1111"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, tpm, _ := pinVaults(t)
			ctx := context.Background()
			v.RecoveryCode()
			if err := v.Create(ctx, "1111", false); err != nil {
				t.Fatal(err)
			}
			call := v.call
			v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
				if r.Operation == vaultv1.Operation_OPERATION_CHANGE {
					if c.taken {
						call(ctx, r)
					}
					return nil, errors.New("cut")
				}
				return call(ctx, r)
			}
			if err := v.Change(ctx, "1111", "2345", false); err == nil {
				t.Fatal("a change cut said done")
			}
			v.call = call
			if v.pins.Sealed("p1") != 2 {
				t.Fatalf("%d keys kept after a cut", v.pins.Sealed("p1"))
			}
			v.Close(ctx)
			// Read again, as at a start of osixia-atoll-agent.
			v.pins = openPins(v.pins.path, tpm)
			if err := v.Open(ctx, c.refused); !errors.Is(err, errVaultWrong) {
				t.Fatalf("the PIN the vault does not take: %v", err)
			}
			if err := v.Open(ctx, c.opens); err != nil {
				t.Fatalf("the PIN the vault takes: %v", err)
			}
			// The next change keeps the key that opens alone, then puts
			// a new one in its place.
			if err := v.Change(ctx, c.opens, "5555", false); err != nil {
				t.Fatal(err)
			}
			if v.pins.Sealed("p1") != 1 {
				t.Fatalf("%d keys kept after a change", v.pins.Sealed("p1"))
			}
			v.Close(ctx)
			for _, pin := range []string{"1111", "2345"} {
				if err := v.Open(ctx, pin); err == nil {
					t.Fatalf("%s opens after the change", pin)
				}
			}
			if err := v.Open(ctx, "5555"); err != nil {
				t.Fatalf("new PIN: %v", err)
			}
		})
	}
}

// The change through the check of the current code (AuthorizeChange,
// FinishChange) draws a new key too.
func TestVaultPINFinishChange(t *testing.T) {
	v, _, given := pinVaults(t)
	ctx := context.Background()
	v.RecoveryCode()
	if err := v.Create(ctx, "1111", false); err != nil {
		t.Fatal(err)
	}
	key := *given
	ticket, err := v.AuthorizeChange(ctx, "1111")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.FinishChange(ctx, ticket, "2345", false); err != nil {
		t.Fatal(err)
	}
	if *given == key || v.pins.Sealed("p1") != 1 {
		t.Fatal("the key of the vault kept")
	}
	v.Close(ctx)
	if err := v.Open(ctx, "2345"); err != nil {
		t.Fatalf("new PIN: %v", err)
	}
}

func TestVaultPINKept(t *testing.T) {
	v, tpm, _ := pinVaults(t)
	ctx := context.Background()
	v.RecoveryCode()
	if err := v.Create(ctx, "1111", false); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	// Read again, as at a start of osixia-atoll-agent.
	v.pins = openPins(v.pins.path, tpm)
	if err := v.Open(ctx, "1111"); err != nil {
		t.Fatalf("after a start: %v", err)
	}
	v.Close(ctx)
	// The TPM waiting: not a wrong PIN, not counted.
	tpm.lockout = true
	if err := v.Open(ctx, "1111"); !errors.Is(err, errVaultTPMWait) || v.refused != 0 {
		t.Fatalf("lockout: %v, %d refused", err, v.refused)
	}
	tpm.lockout = false
	// A creation interrupted after the key was sealed: the former key
	// opens, the pending one is tried after it.
	if _, err := v.pins.Prepare("p1", "1111"); err != nil {
		t.Fatal(err)
	}
	if err := v.Open(ctx, "1111"); err != nil {
		t.Fatalf("with a pending key: %v", err)
	}
}

func TestVaultPINRecover(t *testing.T) {
	v, _, given := pinVaults(t)
	ctx := context.Background()
	code, _ := v.RecoveryCode()
	if err := v.Create(ctx, "1111", false); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	if _, err := v.Recover(ctx, code, "9999", false); err != nil {
		t.Fatal(err)
	}
	key := *given
	v.Close(ctx)
	if err := v.Open(ctx, "1111"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("former PIN: %v", err)
	}
	if err := v.Open(ctx, "9999"); err != nil || len(key) != 2*vaultKeyLen {
		t.Fatalf("new PIN: %v %q", err, key)
	}
}

func TestVaultWithoutPIN(t *testing.T) {
	v, tpm, given := pinVaults(t)
	ctx := context.Background()
	// The tries of the TPM not protected: a long code, the vault's secret.
	tpm.protected = false
	v.RecoveryCode()
	if err := v.Create(ctx, "1111", false); !errors.Is(err, errVaultShort) {
		t.Fatalf("short code without a PIN: %v", err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil || *given != "right secret" || v.pins.Has("p1") {
		t.Fatalf("long code: %v %q", err, *given)
	}
	// A file that does not read: no PIN made, none known.
	path := filepath.Join(t.TempDir(), "vault-pins.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	tpm.protected = true
	broken := openPins(path, tpm)
	if broken.Available() || broken.Has("p1") {
		t.Fatal("a broken file gives a PIN")
	}
	if _, err := broken.Prepare("p1", "1111"); err == nil {
		t.Fatal("a broken file written over")
	}
}

func TestVaultLongToPIN(t *testing.T) {
	v, tpm, given := pinVaults(t)
	ctx := context.Background()
	tpm.protected = false
	v.RecoveryCode()
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	if got := v.State(ctx).MinSecret; got != int32(testCodes().CodeMin.Value) {
		t.Fatalf("long code: minimum %d", got)
	}
	// The limit of the TPM protected since (an administrator code set): the
	// next change makes a PIN, of the minimum of a PIN.
	tpm.protected, v.pins.protected = true, nil
	if got := v.State(ctx).MinSecret; got != int32(testCodes().PINMin.Value) {
		t.Fatalf("PIN: minimum %d", got)
	}
	changed := ""
	call := v.call
	v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_CHANGE {
			changed = string(r.NewSecret)
		}
		return call(ctx, r)
	}
	former := *given
	if err := v.Change(ctx, "right secret", "7777", false); err != nil {
		t.Fatal(err)
	}
	if !v.pins.entry("p1").settled() || len(changed) != 2*vaultKeyLen || changed == former {
		t.Fatalf("the vault got %q", changed)
	}
	v.Close(ctx)
	if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("former long code: %v", err)
	}
	if err := v.Open(ctx, "7777"); err != nil {
		t.Fatalf("PIN: %v", err)
	}
}

func TestVaultLongToPINInterrupted(t *testing.T) {
	v, tpm, _ := pinVaults(t)
	ctx := context.Background()
	tpm.protected = false
	v.RecoveryCode()
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	// Cut between the key sealed and the vault changed: the long code
	// still opens, and the key waiting goes.
	if _, err := v.pins.Prepare("p1", "7777"); err != nil {
		t.Fatal(err)
	}
	if err := v.Open(ctx, "right secret"); err != nil {
		t.Fatalf("long code after a cut: %v", err)
	}
	if v.pins.Has("p1") {
		t.Fatal("the key waiting stayed")
	}
}
