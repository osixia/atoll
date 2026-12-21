package policy

import "testing"

// The lending of a device to the computer: asked when not given and read
// strictly.
func TestLend(t *testing.T) {
	if got := LendOf(nil); got != LendAsk {
		t.Fatalf("not given: %q", got)
	}
	p, err := Parse([]byte(`{"lend":{"value":"never","imposed":true}}`))
	if err != nil || LendOf(p.Lend) != LendNever || !p.Lend.Imposed {
		t.Fatalf("parse: %+v, %v", p.Lend, err)
	}
	if _, err := Parse([]byte(`{"lend":{"value":"sometimes"}}`)); err == nil {
		t.Fatal("unknown value accepted")
	}
	for _, c := range []struct {
		a, b, harder Lend
	}{{LendAlways, LendAsk, LendAsk}, {LendAsk, LendNever, LendNever}, {LendNever, LendAlways, LendNever}} {
		if got := c.a.Harden(c.b); got != c.harder {
			t.Fatalf("%q with %q: %q", c.a, c.b, got)
		}
	}
}

func TestLendLocks(t *testing.T) {
	local := Policy{Lend: &Setting[Lend]{Value: LendAlways}}
	mdm := &MDMLayer[Policy]{Document: Policy{Lend: &Setting[Lend]{Value: LendNever}}, Locks: map[string]Lock{}}
	check := func(want Lend, imposed bool, lock Lock) {
		t.Helper()
		got := ResolvePolicy(local, mdm)
		if got.Lend == nil || got.Lend.Value != want || got.Lend.Imposed != imposed || got.Locked["lend"] != lock {
			t.Fatalf("lend %+v, locks %v, want %s imposed=%t lock=%q", got.Lend, got.Locked, want, imposed, lock)
		}
	}
	check(LendAlways, false, "")
	mdm.Locks["lend"] = LockPerson
	check(LendNever, true, LockPerson)
	local.Lend = &Setting[Lend]{Value: LendAsk, Imposed: true}
	check(LendAsk, true, "")
	mdm.Locks["lend"] = LockAll
	check(LendNever, true, LockAll)
	mdm.Document.Lend.Value = LendAlways
	check(LendAlways, true, LockAll)
}
