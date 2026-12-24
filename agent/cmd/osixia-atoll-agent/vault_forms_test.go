package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/fido2"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

const (
	oldCode   = "old code 1"
	newCode   = "new code 2"
	wrongCode = "wrong code"
)

var formNames = map[codeMode]string{modeLong: "long code", modePIN: "PIN", modeKey: "security key"}

// formsCut is what a power cut leaves: the files of osixia-atoll-agent whose
// directory was synchronised, and the header of the vault.
type formsCut struct {
	files map[string]string
	slots map[string]string
}

// cutComputer is a computer whose TPM and security key outlive the cuts,
// with the header of one vault: its slots, changed in the steps of
// internal/vault (replace, change, recover), and each state it went through.
type cutComputer struct {
	t      *testing.T
	tpm    *fakeTPM
	key    *fakeSecurityKey
	dir    string
	disk   map[string]string
	slots  map[string]string
	open   bool
	asked  map[vaultv1.Operation]int
	states []formsCut
	// failAfter has the service fail after so many steps of a change, its
	// answer lost when lost; -1 for never.
	failAfter int
	lost      bool
}

func newCutComputer(t *testing.T) *cutComputer {
	c := &cutComputer{t: t, tpm: &fakeTPM{protected: true}, key: &fakeSecurityKey{creds: map[string][]byte{}, touched: true},
		dir: t.TempDir(), disk: map[string]string{}, asked: map[vaultv1.Operation]int{}, failAfter: -1}
	former := syncDirectory
	syncDirectory = func(dir string) error {
		if dir == c.dir {
			c.synced()
		}
		return former(dir)
	}
	available := fido2Available
	fido2Available = func() bool { return true }
	t.Cleanup(func() { syncDirectory, fido2Available = former, available })
	return c
}

func (c *cutComputer) read() map[string]string {
	files := map[string]string{}
	for _, name := range []string{"vault-pins.json", "vault-keys.json"} {
		if data, err := os.ReadFile(filepath.Join(c.dir, name)); err == nil {
			files[name] = string(data)
		}
	}
	return files
}

func (c *cutComputer) synced() { c.disk = c.read(); c.record() }

func (c *cutComputer) record() {
	c.states = append(c.states, formsCut{maps.Clone(c.disk), maps.Clone(c.slots)})
}

// start is osixia-atoll-agent started on the computer as it is.
func (c *cutComputer) start() *vaults {
	v := newVaults(1000, func() string { return "p1" }, testCodes)
	v.pins = openPins(filepath.Join(c.dir, "vault-pins.json"), c.tpm)
	v.keys = openKeys(filepath.Join(c.dir, "vault-keys.json"))
	v.fido = fido2.Tool{Run: c.key.run}
	v.holdKey = func() (string, func(), error) { return "/dev/hidraw9", func() {}, nil }
	v.call = c.serve
	c.key.left = 8
	return v
}

// startFrom is start after a cut that left s.
func (c *cutComputer) startFrom(s formsCut) *vaults {
	c.t.Helper()
	for _, name := range []string{"vault-pins.json", "vault-keys.json"} {
		path := filepath.Join(c.dir, name)
		os.Remove(path)
		if data, ok := s.files[name]; ok {
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				c.t.Fatal(err)
			}
		}
	}
	c.disk, c.slots, c.open, c.states, c.failAfter = maps.Clone(s.files), maps.Clone(s.slots), false, nil, -1
	return c.start()
}

func (c *cutComputer) serve(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
	c.asked[r.Operation]++
	answer := func(o vaultv1.Outcome) (*vaultv1.Response, error) {
		return &vaultv1.Response{Outcome: o, Exists: c.slots != nil, Open: c.open}, nil
	}
	holds := func(key []byte, slots ...string) string {
		for _, s := range slots {
			if k, ok := c.slots[s]; ok && k == string(key) {
				return s
			}
		}
		return ""
	}
	failed := false
	left := c.failAfter
	step := func(do func()) {
		if left == 0 {
			failed = true
		}
		if failed {
			return
		}
		left--
		do()
		c.record()
	}
	set := func(slot string, key []byte) { step(func() { c.slots[slot] = string(key) }) }
	kill := func(slot string) {
		if _, ok := c.slots[slot]; ok {
			step(func() { delete(c.slots, slot) })
		}
	}
	replace := func(slot, spare string, key []byte) {
		kill(spare)
		set(spare, key)
		kill(slot)
		set(slot, key)
		kill(spare)
	}
	switch r.Operation {
	case vaultv1.Operation_OPERATION_CREATE:
		if c.slots != nil {
			return answer(vaultv1.Outcome_OUTCOME_EXISTS)
		}
		step(func() {
			c.slots, c.open = map[string]string{"0": string(r.Secret), "1": string(r.Recovery)}, true
		})
	case vaultv1.Operation_OPERATION_OPEN, vaultv1.Operation_OPERATION_VERIFY:
		switch {
		case c.slots == nil:
			return answer(vaultv1.Outcome_OUTCOME_MISSING)
		case r.Operation == vaultv1.Operation_OPERATION_VERIFY && !c.open:
			return answer(vaultv1.Outcome_OUTCOME_BUSY)
		case holds(r.Secret, "0", "2") == "":
			return answer(vaultv1.Outcome_OUTCOME_WRONG_SECRET)
		}
		c.open = true
	case vaultv1.Operation_OPERATION_CLOSE:
		c.open = false
	case vaultv1.Operation_OPERATION_CHANGE:
		if !c.open {
			return answer(vaultv1.Outcome_OUTCOME_BUSY)
		}
		switch holds(r.Secret, "0", "2") {
		case "":
			return answer(vaultv1.Outcome_OUTCOME_WRONG_SECRET)
		case "0":
			replace("0", "2", r.NewSecret)
		case "2":
			kill("0")
			set("0", r.NewSecret)
			kill("2")
		}
	case vaultv1.Operation_OPERATION_RECOVER:
		if holds(r.Recovery, "1", "3") == "" {
			return answer(vaultv1.Outcome_OUTCOME_WRONG_SECRET)
		}
		kill("0")
		kill("2")
		set("0", r.NewSecret)
		replace("1", "3", r.NewRecovery)
		c.open = c.open || !failed
	}
	if failed && c.lost {
		return nil, errors.New("cut")
	}
	if failed {
		return answer(vaultv1.Outcome_OUTCOME_FAILED)
	}
	return answer(vaultv1.Outcome_OUTCOME_DONE)
}

// mode has the next code be of mode.
func (c *cutComputer) mode(v *vaults, mode codeMode) bool {
	c.tpm.protected = mode == modePIN
	v.pins.Reset()
	return mode == modeKey
}

// made is a computer whose vault opens by oldCode in mode, and its recovery
// code.
func made(t *testing.T, mode codeMode) (*cutComputer, *vaults, string) {
	t.Helper()
	c := newCutComputer(t)
	v := c.start()
	recovery, err := v.RecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Create(context.Background(), oldCode, c.mode(v, mode)); err != nil {
		t.Fatal(err)
	}
	if forms := v.codeForms("p1"); len(forms) != 1 || forms[0] != mode || v.unsettled("p1") {
		t.Fatalf("made in %v, wanted %v", forms, mode)
	}
	return c, v, recovery
}

// opens tells whether code opens the vault after a cut that left s. Then, it
// alone does: nothing pending on the disk, a single secret in the header,
// also after a cut at each step of what the opening ended.
func (c *cutComputer) opens(s formsCut, code string, nested bool) bool {
	c.t.Helper()
	ctx := context.Background()
	v := c.startFrom(s)
	err := v.Open(ctx, code)
	if err != nil {
		if !errors.Is(err, errVaultWrong) && !errors.Is(err, errVaultTPM) && !errors.Is(err, errKeyOther) || c.open {
			c.t.Fatalf("%q refused: %v", code, err)
		}
		if !maps.Equal(c.slots, s.slots) || !maps.Equal(c.read(), s.files) {
			c.t.Fatalf("%q refused changed something", code)
		}
		return false
	}
	during := c.states
	end := formsCut{c.read(), maps.Clone(c.slots)}
	if v = c.startFrom(end); v.unsettled("p1") || len(v.codeForms("p1")) != 1 {
		c.t.Fatalf("opened by %q, still pending: %v", code, end.files)
	}
	if _, spare := end.slots["2"]; spare {
		c.t.Fatalf("opened by %q, two secrets in the header: %v", code, end.slots)
	}
	if err := v.Open(ctx, code); err != nil {
		c.t.Fatalf("%q opened once: %v", code, err)
	}
	if nested {
		for i, s := range during {
			if !c.opens(s, code, false) {
				c.t.Fatalf("%q opened, then no longer after a cut at step %d of the end of the change: %v", code, i, s)
			}
		}
	}
	return true
}

// checkStates checks every state of a change: the former code or the new
// one opens, or the recovery code typed; a wrong code never, counted once.
func (c *cutComputer) checkStates(states []formsCut, recovery string) {
	c.t.Helper()
	for i, s := range states {
		for name, data := range s.files {
			for _, code := range []string{oldCode, newCode} {
				sum := sha256.Sum256([]byte(code))
				for _, trace := range []string{code, base64.StdEncoding.EncodeToString([]byte(code)), hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sum[:])} {
					if bytes.Contains([]byte(data), []byte(trace)) {
						c.t.Fatalf("step %d: a code or its print in %s", i, name)
					}
				}
			}
		}
		v := c.startFrom(s)
		if s.slots == nil {
			continue
		}
		if err := v.Open(context.Background(), wrongCode); !errors.Is(err, errVaultWrong) || v.refused != 1 {
			c.t.Fatalf("step %d: a wrong code: %v, %d tries counted", i, err, v.refused)
		}
		former, next := c.opens(s, oldCode, true), c.opens(s, newCode, true)
		if !former && !next && (recovery == "" || s.slots["1"] != recovery && s.slots["3"] != recovery) {
			c.t.Fatalf("step %d: nothing the person has opens the vault: %v", i, s)
		}
	}
	last := states[len(states)-1]
	if c.opens(last, oldCode, true) || !c.opens(last, newCode, true) {
		c.t.Fatal("the change done, the former code opens or the new one does not")
	}
}

func eachForm(t *testing.T, test func(t *testing.T, from, to codeMode)) {
	for _, from := range []codeMode{modeLong, modePIN, modeKey} {
		for _, to := range []codeMode{modeLong, modePIN, modeKey} {
			t.Run(formNames[from]+" to "+formNames[to], func(t *testing.T) { test(t, from, to) })
		}
	}
}

// A creation cut at each step: the vault, once there, opens by its code.
func TestVaultCreateCut(t *testing.T) {
	for mode, name := range formNames {
		t.Run(name, func(t *testing.T) {
			c := newCutComputer(t)
			v := c.start()
			if _, err := v.RecoveryCode(); err != nil {
				t.Fatal(err)
			}
			if err := v.Create(context.Background(), newCode, c.mode(v, mode)); err != nil {
				t.Fatal(err)
			}
			c.checkStates(c.states, "")
		})
	}
}

// A change of code cut at each step, in the files and in the header, from
// each form to each other. From a PIN, a code is a PIN or a key.
func TestVaultChangeCut(t *testing.T) {
	eachForm(t, func(t *testing.T, from, to codeMode) {
		if from == modeKey && to == modeKey || from == modePIN && to == modeLong {
			t.Skip("the vault untouched, or never offered")
		}
		for _, steps := range []string{"one step", "two steps"} {
			c, v, _ := made(t, from)
			ctx := context.Background()
			c.states = nil
			c.record()
			useKey := c.mode(v, to)
			if steps == "one step" {
				if err := v.Change(ctx, oldCode, newCode, useKey); err != nil {
					t.Fatal(err)
				}
			} else {
				ticket, err := v.AuthorizeChange(ctx, oldCode)
				if err != nil {
					t.Fatal(err)
				}
				if err := v.FinishChange(ctx, ticket, newCode, useKey); err != nil {
					t.Fatal(err)
				}
			}
			if len(c.states) < 5 {
				t.Fatalf("%d states seen", len(c.states))
			}
			c.checkStates(c.states, "")
		}
	})
}

// A recovery by the recovery code cut at each step: the recovery code typed
// still opens, or the new code of unlocking does. The new recovery code,
// not shown yet, is never the only way in.
func TestVaultRecoverCut(t *testing.T) {
	eachForm(t, func(t *testing.T, from, to codeMode) {
		c, v, recovery := made(t, from)
		if from == modeKey && to == modeKey {
			// Another key, that takes the new code.
			c.key.pin = ""
		}
		v.Close(context.Background())
		c.states = nil
		c.record()
		if _, err := v.Recover(context.Background(), recovery, newCode, c.mode(v, to)); err != nil {
			t.Fatal(err)
		}
		c.checkStates(c.states, recovery)
	})
}

// The service failing, or its answer lost, after each step of a change: the
// former code or the new one opens, at the locked screen as at the opening,
// without a new start of osixia-atoll-agent.
func TestVaultChangeUnconfirmed(t *testing.T) {
	eachForm(t, func(t *testing.T, from, to codeMode) {
		if from == modeKey && to == modeKey || from == modePIN && to == modeLong {
			t.Skip("the vault untouched, or never offered")
		}
		ctx := context.Background()
		for _, lost := range []bool{false, true} {
			for n := 0; ; n++ {
				c, v, _ := made(t, from)
				c.failAfter, c.lost = n, lost
				err := v.Change(ctx, oldCode, newCode, c.mode(v, to))
				if err == nil {
					break
				}
				c.failAfter = -1
				c.key.left = 8
				if v.CheckUnlock(ctx, oldCode) != nil && v.CheckUnlock(ctx, newCode) != nil {
					t.Fatalf("failed after %d steps: no code unlocks", n)
				}
				v.Close(ctx)
				c.key.left = 8
				if v.Open(ctx, oldCode) != nil && v.Open(ctx, newCode) != nil {
					t.Fatalf("failed after %d steps: no code opens", n)
				}
				if v.unsettled("p1") || len(c.slots) != 2 {
					t.Fatalf("failed after %d steps, opened, still pending: %v", n, c.slots)
				}
			}
		}
	})
}

// longPending is a vault whose change to a long code was cut, from mode, its
// header taking the new code or not yet.
func longPending(t *testing.T, mode codeMode, taken bool) (*cutComputer, *vaults) {
	t.Helper()
	c, v, recovery := made(t, mode)
	v.Close(context.Background())
	c.states = nil
	if _, err := v.Recover(context.Background(), recovery, newCode, c.mode(v, modeLong)); err != nil {
		t.Fatal(err)
	}
	for _, s := range c.states {
		if (s.slots["0"] == newCode) == taken && len(s.slots) == 2 {
			return c, c.startFrom(s)
		}
	}
	t.Fatal("no such state")
	return nil, nil
}

// Two forms tried are one try, and a key left unplugged does not make the
// tries of a long code free.
func TestVaultPendingTriesCounted(t *testing.T) {
	ctx := context.Background()
	c, v := longPending(t, modeKey, true)
	v.tries = openTries(filepath.Join(t.TempDir(), "tries.json"), nil)
	unplugged := errors.New("no key plugged in")
	v.holdKey = func() (string, func(), error) { return "", nil, unplugged }
	for n := 1; n <= vaultFreeTries; n++ {
		if err := v.Open(ctx, wrongCode); !errors.Is(err, errVaultWrong) || err.Error() != unplugged.Error() || v.refused != n || v.tries.Refused("p1") != n {
			t.Fatalf("try %d: %v, %d counted, %d kept", n, err, v.refused, v.tries.Refused("p1"))
		}
	}
	asked := c.asked[vaultv1.Operation_OPERATION_OPEN]
	if err := v.Open(ctx, newCode); !errors.Is(err, errVaultWait) || c.asked[vaultv1.Operation_OPERATION_OPEN] != asked {
		t.Fatalf("no wait, or the vault asked: %v", err)
	}
}

// The TPM waiting: a pending change is no way around it.
func TestVaultPendingTPMWait(t *testing.T) {
	ctx := context.Background()
	c, v := longPending(t, modePIN, true)
	c.tpm.lockout = true
	for _, code := range []string{oldCode, newCode, wrongCode} {
		if err := v.Open(ctx, code); !errors.Is(err, errVaultTPMWait) || c.asked[vaultv1.Operation_OPERATION_OPEN] != 0 || v.refused != 0 {
			t.Fatalf("%q: %v, the vault asked %d times", code, err, c.asked[vaultv1.Operation_OPERATION_OPEN])
		}
	}
	c.tpm.lockout = false
	if err := v.Open(ctx, newCode); err != nil {
		t.Fatal(err)
	}
}

// A note put by hand in the file of a vault opened by a PIN or a key opens
// nothing more, and goes at the next opening.
func TestVaultForgedNote(t *testing.T) {
	for _, mode := range []codeMode{modePIN, modeKey} {
		t.Run(formNames[mode], func(t *testing.T) {
			c, v, _ := made(t, mode)
			v.Close(context.Background())
			if noted, err := v.noteCode("p1"); err != nil || !noted {
				t.Fatal(err)
			}
			forged := formsCut{c.read(), maps.Clone(c.slots)}
			if c.opens(forged, newCode, false) || c.opens(forged, wrongCode, false) {
				t.Fatal("a note opened the vault")
			}
			if !c.opens(forged, oldCode, false) {
				t.Fatal("the code of the person refused")
			}
		})
	}
}

// An old copy of the files put back after a change to a long code opens
// nothing by the former PIN.
func TestVaultOldCopyAfterChange(t *testing.T) {
	c, v, recovery := made(t, modePIN)
	former := c.read()
	v.Close(context.Background())
	c.states = nil
	if _, err := v.Recover(context.Background(), recovery, newCode, c.mode(v, modeLong)); err != nil {
		t.Fatal(err)
	}
	for _, files := range []map[string]string{former, c.states[0].files} {
		if c.opens(formsCut{files, maps.Clone(c.slots)}, oldCode, false) {
			t.Fatal("the former PIN opens with an old copy")
		}
	}
}

// A recovery refused after one cut takes back only what it prepared: the
// code the vault took before still opens it.
func TestVaultRefusedRecoveryKeepsPending(t *testing.T) {
	ctx := context.Background()
	for _, taken := range []codeMode{modeLong, modePIN, modeKey} {
		for _, refused := range []codeMode{modeLong, modePIN, modeKey} {
			t.Run(fmt.Sprintf("%s then %s", formNames[taken], formNames[refused]), func(t *testing.T) {
				c, v, recovery := made(t, modePIN)
				v.Close(ctx)
				// All the steps of the header but the last, its answer lost.
				c.failAfter, c.lost = 5, true
				if _, err := v.Recover(ctx, recovery, newCode, c.mode(v, taken)); err == nil {
					t.Fatal("not cut")
				}
				v = c.startFrom(formsCut{c.read(), maps.Clone(c.slots)})
				// The recovery code of before is no longer that of the vault.
				if _, err := v.Recover(ctx, recovery, newCode+" bis", c.mode(v, refused) && c.key.pin == ""); !errors.Is(err, errVaultWrongCode) {
					t.Fatalf("former recovery code: %v", err)
				}
				if !c.opens(formsCut{c.read(), maps.Clone(c.slots)}, newCode, false) {
					t.Fatal("the code the vault took lost")
				}
			})
		}
	}
}

func TestCodeEntryBounds(t *testing.T) {
	ok := func(k *int) bool { return k != nil }
	var e codeEntry[int]
	if e.valid(ok) || !e.withCode(true).valid(ok) {
		t.Fatal("an entry of nothing")
	}
	for i := range maxPending + 2 {
		e = e.with(&i)
	}
	if len(e.Pending) != maxPending || *e.Pending[maxPending-1] != maxPending+1 || !e.valid(ok) {
		t.Fatalf("%d pending", len(e.Pending))
	}
	e.Pending = append(e.Pending, nil)
	if e.valid(ok) {
		t.Fatal("too many, or an empty one, taken")
	}
}

// A change to a long code cut after another cut left both files with a key:
// the end of it, cut in turn, never forgets that a long code opens before
// the last key that does not.
func TestVaultNoteForgottenLast(t *testing.T) {
	c, v, _ := made(t, modeKey)
	if _, err := v.pins.Prepare("p1", oldCode); err != nil {
		t.Fatal(err)
	}
	if err := v.pins.update("p1", func(e pinEntry) pinEntry { return e.only(1) }); err != nil {
		t.Fatal(err)
	}
	if noted, err := v.noteCode("p1"); err != nil || !noted {
		t.Fatal(err)
	}
	c.slots["0"] = newCode
	if !c.opens(formsCut{c.read(), maps.Clone(c.slots)}, newCode, true) {
		t.Fatal("the long code refused")
	}
}
