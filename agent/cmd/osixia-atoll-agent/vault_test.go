package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vpn"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// testVaults stands for osixia-atoll-vault: a vault of secret "right secret"
// and of the recovery code given at its creation.
func testVaults(t *testing.T) (*vaults, *time.Time, *int) {
	now := time.Unix(1_800_000_000, 0)
	calls := 0
	exists, open := false, false
	secret, recovery := "right secret", ""
	drawn := 0
	v := newVaults(1000, func() string { return "p1" }, testCodes)
	start := now
	v.now = func() time.Time { return now }
	// Moving now moves the time elapsed too, as without a change of the
	// clock of the computer.
	v.elapsed = func() time.Duration { return now.Sub(start) }
	v.newCode = func() (string, error) {
		drawn++
		return strings.Repeat(string(recoveryAlphabet[drawn]), recoveryLength), nil
	}
	v.call = func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		calls++
		if r.Uid != 1000 || r.Person != "p1" {
			t.Fatalf("account %d, person %q", r.Uid, r.Person)
		}
		outcome := vaultv1.Outcome_OUTCOME_DONE
		switch r.Operation {
		case vaultv1.Operation_OPERATION_CREATE:
			if len(r.Recovery) != recoveryLength {
				t.Fatalf("created without a recovery code: %q", r.Recovery)
			}
			exists, open, secret, recovery = true, true, string(r.Secret), string(r.Recovery)
		case vaultv1.Operation_OPERATION_RECOVER:
			// Open, the service checks it without closing it.
			switch {
			case string(r.Recovery) != recovery:
				outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
			default:
				open, secret, recovery = true, string(r.NewSecret), string(r.NewRecovery)
			}
		case vaultv1.Operation_OPERATION_OPEN:
			if string(r.Secret) != secret {
				outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
			} else {
				exists, open = true, true
			}
		case vaultv1.Operation_OPERATION_CLOSE:
			open = false
		case vaultv1.Operation_OPERATION_VERIFY:
			if !open {
				outcome = vaultv1.Outcome_OUTCOME_BUSY
			} else if string(r.Secret) != secret {
				outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
			}
		case vaultv1.Operation_OPERATION_CHANGE:
			if string(r.Secret) != secret {
				outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
			} else {
				secret = string(r.NewSecret)
			}
		}
		return &vaultv1.Response{Outcome: outcome, Exists: exists, Open: open}, nil
	}
	return v, &now, &calls
}

func TestVaultTries(t *testing.T) {
	v, now, _ := testVaults(t)
	ctx := context.Background()
	if err := v.Create(ctx, "short", false); !errors.Is(err, errVaultShort) {
		t.Fatalf("short secret: %v", err)
	}
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	if s := v.State(ctx); !s.Available || !s.Exists || !s.Open {
		t.Fatalf("state: %v", s)
	}
	v.Close(ctx)
	for range vaultFreeTries - 1 {
		if err := v.Open(ctx, "wrong"); !errors.Is(err, errVaultWrong) {
			t.Fatalf("wrong: %v", err)
		}
	}
	if s := v.State(ctx); s.RetryAfter != 0 {
		t.Fatalf("waits too soon: %v", s)
	}
	v.Open(ctx, "wrong")
	if s := v.State(ctx); s.RetryAfter != now.Add(vaultFirstWait).Unix() {
		t.Fatalf("does not wait: %v", s)
	}
	// While it waits, even the right secret is not tried.
	if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultWait) {
		t.Fatalf("while waiting: %v", err)
	}
	*now = now.Add(vaultFirstWait)
	v.Open(ctx, "wrong")
	if s := v.State(ctx); s.RetryAfter != now.Add(2*vaultFirstWait).Unix() {
		t.Fatalf("does not double: %v", s)
	}
	*now = now.Add(time.Hour)
	if err := v.Open(ctx, "right secret"); err != nil || v.refused != 0 {
		t.Fatalf("right: %v %d", err, v.refused)
	}
}

// The wait is measured on the time elapsed since osixia-atoll-agent
// started: the clock of the computer put forward neither ends it nor
// shortens it, and the interface is told now plus what is left.
func TestVaultWaitIgnoresClock(t *testing.T) {
	v, _, _ := testVaults(t)
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	wall := time.Unix(1_800_000_000, 0)
	var elapsed time.Duration
	v.now = func() time.Time { return wall }
	v.elapsed = func() time.Duration { return elapsed }
	for range vaultFreeTries {
		v.Open(ctx, "wrong")
	}
	elapsed += 10*time.Second + 300*time.Millisecond
	wall = wall.Add(48 * time.Hour)
	left := vaultFirstWait - 10*time.Second - 300*time.Millisecond
	if got, want := v.State(ctx).RetryAfter, wall.Add(left).Unix()+1; got != want {
		t.Fatalf("retry after %d, want %d (now plus what is left, rounded up)", got, want)
	}
	if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultWait) {
		t.Fatalf("the clock put forward ends the wait: %v", err)
	}
	elapsed += left
	if s := v.State(ctx); s.RetryAfter != 0 {
		t.Fatalf("still waits once elapsed: %v", s)
	}
	if err := v.Open(ctx, "right secret"); err != nil {
		t.Fatal(err)
	}
}

// The state is asked once, then kept from the operations; the secret
// never comes back.
func TestWithVault(t *testing.T) {
	v, _, calls := testVaults(t)
	var seen []*agentv1.Request
	call := withVault(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		seen = append(seen, r)
		return &agentv1.Response{}
	}, v, func() {})
	ctx := context.Background()
	for range 3 {
		if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); !r.Vault.Available || r.Vault.Exists {
			t.Fatalf("snapshot: %v", r.Vault)
		}
	}
	if *calls != 1 {
		t.Fatalf("%d calls for the state", *calls)
	}
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_VAULT_RECOVERY_CODE})
	if len(r.VaultRecoveryCode) != recoveryLength {
		t.Fatalf("code: %v", r)
	}
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CREATE_VAULT, VaultSecret: "right secret"})
	if r.Error != "" || !r.Vault.Open {
		t.Fatalf("create: %v", r)
	}
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_OPEN_VAULT, VaultSecret: "wrong"})
	if r.Error != errVaultWrong.Error() {
		t.Fatalf("wrong: %v", r)
	}
	if r.VaultRecoveryCode != "" {
		t.Fatalf("code given back: %v", r)
	}
	for _, request := range seen {
		if request.VaultSecret != "" || request.VaultRecovery != "" || request.Action != agentv1.Action_ACTION_SNAPSHOT {
			t.Fatalf("passed on: %v", request)
		}
	}
}

// The code shown before the creation is the one kept; drawn again only when
// osixia-atoll-agent lost it, which the person is told before anything is made.
func TestRecoveryCode(t *testing.T) {
	v, _, calls := testVaults(t)
	ctx := context.Background()
	if err := v.Create(ctx, "right secret", false); !errors.Is(err, errVaultCodeLost) || *calls != 0 {
		t.Fatalf("without a code shown: %v, %d calls", err, *calls)
	}
	first, _ := v.RecoveryCode()
	if again, _ := v.RecoveryCode(); again != first {
		t.Fatalf("drawn again: %s %s", first, again)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	if v.pending != "" {
		t.Fatal("the code stayed in memory")
	}
	code := []rune(strings.Repeat(string(recoveryAlphabet[1]), recoveryLength))
	for i, want := range []struct {
		typed string
		ok    bool
	}{
		{string(code), true},
		{"1111-1111-1111-1111-1111-1111", true},
		{"llll iiii 1111 1111 1111 1111", true},
		{"1111", false},
		{"1111-1111-1111-1111-1111-111U", false},
	} {
		if got, ok := normalRecoveryCode(want.typed); ok != want.ok || ok && got != string(code) {
			t.Errorf("%d %q: %q %v", i, want.typed, got, ok)
		}
	}
	for range 100 {
		c, err := newRecoveryCode()
		if _, ok := normalRecoveryCode(c); err != nil || !ok {
			t.Fatalf("drawn %q: %v", c, err)
		}
	}
}

// A recovery code opens once, counted as the secrets; a new secret and a
// new code replace the former ones.
func TestRecover(t *testing.T) {
	v, now, _ := testVaults(t)
	ctx := context.Background()
	code, _ := v.RecoveryCode()
	v.Create(ctx, "right secret", false)
	if _, err := v.Recover(ctx, code, "new secret", false); !errors.Is(err, errVaultOpen) {
		t.Fatalf("open: %v", err)
	}
	v.Close(ctx)
	if _, err := v.Recover(ctx, code, "short", false); !errors.Is(err, errVaultShort) {
		t.Fatalf("short secret: %v", err)
	}
	if _, err := v.Recover(ctx, "not a code", "new secret", false); !errors.Is(err, errVaultCodeForm) || v.refused != 0 {
		t.Fatalf("not a code: %v, %d counted", err, v.refused)
	}
	wrong := strings.Repeat("Z", recoveryLength)
	for range vaultFreeTries {
		if _, err := v.Recover(ctx, wrong, "new secret", false); !errors.Is(err, errVaultWrongCode) {
			t.Fatalf("wrong code: %v", err)
		}
	}
	// Codes and secrets share the count.
	if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultWait) {
		t.Fatalf("after wrong codes: %v", err)
	}
	*now = now.Add(time.Hour)
	next, err := v.Recover(ctx, strings.ToLower(code), "new secret", false)
	if err != nil || next == code || len(next) != recoveryLength || v.refused != 0 {
		t.Fatalf("recover: %q %v %d", next, err, v.refused)
	}
	v.Close(ctx)
	if _, err := v.Recover(ctx, code, "other secret", false); !errors.Is(err, errVaultWrongCode) {
		t.Fatalf("former code: %v", err)
	}
	if err := v.Open(ctx, "new secret"); err != nil {
		t.Fatalf("new secret: %v", err)
	}
}

func TestVaultUnavailable(t *testing.T) {
	v, _, calls := testVaults(t)
	v.call = func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
		*calls++
		return nil, errors.New("no service")
	}
	ctx := context.Background()
	if s := v.State(ctx); s.Available {
		t.Fatalf("state: %v", s)
	}
	if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultAvailable) {
		t.Fatalf("open: %v", err)
	}
}

func TestVaultLocked(t *testing.T) {
	v, _, _ := testVaults(t)
	if !v.Locked() {
		t.Fatal("unlocked before the state is known")
	}
	changes := 0
	call := withVaultLock(withVault(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{}
	}, v, func() { changes++ }), v.Locked, func() bool { return false })
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET}); r.Error != errVaultLocked.Error() {
		t.Fatalf("added while locked: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); r.Error != "" || changes != 0 {
		t.Fatalf("snapshot: %v, %d changes", r, changes)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CREATE_VAULT, VaultSecret: "right secret"}); r.Error != "" || v.Locked() || changes != 1 {
		t.Fatalf("create: %v, locked %v, %d changes", r, v.Locked(), changes)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET}); r.Error != "" {
		t.Fatalf("refused once open: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CLOSE_VAULT}); r.Error != "" || !v.Locked() || changes != 2 {
		t.Fatalf("close: %v, locked %v, %d changes", r, v.Locked(), changes)
	}
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_USB_ATTACH, agentv1.Action_ACTION_SEND_FILES, agentv1.Action_ACTION_SEND_CLIPBOARD, agentv1.Action_ACTION_RUN_GUEST_UPDATE, agentv1.Action_ACTION_UPDATE_ISLET} {
		if r := call(ctx, &agentv1.Request{Action: a}); r.Error != errVaultLocked.Error() {
			t.Fatalf("%v while locked: %v", a, r)
		}
	}
	// Removing an islet and the snapshot still pass.
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_ISLET}); r.Error != "" {
		t.Fatalf("remove: %v", r)
	}
}

func TestVaultLockedUnavailable(t *testing.T) {
	v, _, _ := testVaults(t)
	v.call = func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
		return nil, errors.New("no service")
	}
	v.State(context.Background())
	if !v.Locked() {
		t.Fatal("unlocked without the service")
	}
}

// Locked, every islet is without network, whatever its policy.
func TestLockedBound(t *testing.T) {
	locked := false
	bound := lockedBound(func(string) vpn.Bound { return vpn.Bound{NoCapture: true} }, func() bool { return locked })
	if b := bound("travail"); b.NoNetwork || !b.NoCapture {
		t.Fatalf("unlocked: %+v", b)
	}
	locked = true
	if b := bound("travail"); !b.NoNetwork || !b.NoCapture {
		t.Fatalf("locked: %+v", b)
	}
}

// Changing the secret checks the current one, its wrong tries counted as
// at the opening, and bounds the new one.
func TestVaultChange(t *testing.T) {
	v, now, _ := testVaults(t)
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	if err := v.Change(ctx, "right secret", "short", false); !errors.Is(err, errVaultShort) {
		t.Fatalf("short: %v", err)
	}
	for range vaultFreeTries {
		if err := v.Change(ctx, "wrong", "a new secret", false); !errors.Is(err, errVaultWrong) {
			t.Fatalf("wrong: %v", err)
		}
	}
	if err := v.Change(ctx, "right secret", "a new secret", false); !errors.Is(err, errVaultWait) {
		t.Fatalf("not waiting: %v", err)
	}
	*now = now.Add(vaultMaxWait)
	if err := v.Change(ctx, "right secret", "a new secret", false); err != nil {
		t.Fatal(err)
	}
	if err := v.Open(ctx, "a new secret"); err != nil {
		t.Fatalf("the new secret: %v", err)
	}
}

// testCodes is a policy of the shortest codes it may want, for the tests
// written with short codes (4 for a PIN, 8 for a long code).
func testCodes() policy.Policy {
	return policy.Policy{PINMin: &policy.Setting[int]{Value: 4}, CodeMin: &policy.Setting[int]{Value: 8}}
}

func TestInvalidVaultStateIsUnavailable(t *testing.T) {
	for _, bad := range []*vaultv1.Response{
		{Outcome: vaultv1.Outcome_OUTCOME_FAILED},
		{Outcome: vaultv1.Outcome_OUTCOME_DONE, Open: true},
	} {
		v, _, _ := testVaults(t)
		v.call = func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
			if r.Operation != vaultv1.Operation_OPERATION_STATE {
				t.Fatalf("unexpected operation %v", r.Operation)
			}
			return bad, nil
		}
		ctx := context.Background()
		if v.State(ctx).Available || !v.Locked() || v.CheckUnlock(ctx, "") == nil {
			t.Fatal("invalid vault state accepted")
		}
		if err := v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CREATE}); err == nil {
			t.Fatal("creation allowed with unknown state")
		}
	}
}

// « Qui êtes-vous ? » on our ISO: nobody chosen nor account served, the
// service is not started and everything stays refused; the person chosen,
// her vault is asked at once.
func TestVaultNobodyChosen(t *testing.T) {
	v, _, calls := testVaults(t)
	ctx := context.Background()
	person := ""
	v.person, v.uid, v.bound = func() string { return person }, 0, &boundAccount{}
	refused := func(when string) {
		t.Helper()
		for range 3 {
			if s := v.State(ctx); s.Available || s.Exists || s.Open || !v.Locked() {
				t.Fatalf("%s: %+v", when, s)
			}
		}
		if err := v.Open(ctx, "right secret"); !errors.Is(err, errVaultAvailable) {
			t.Fatalf("%s: opened: %v", when, err)
		}
		if *calls != 0 {
			t.Fatalf("%s: %d calls to the service", when, *calls)
		}
	}
	refused("nobody")
	person = "p1"
	refused("account not served")
	v.bound.set(servedAccount{uid: 1000, gid: 1000})
	v.Forget()
	if s := v.State(ctx); !s.Available || *calls != 1 {
		t.Fatalf("chosen: %+v, %d calls", s, *calls)
	}
	if err := v.Open(ctx, "right secret"); err != nil || v.Locked() {
		t.Fatal("not opened once chosen: ", err)
	}
}
