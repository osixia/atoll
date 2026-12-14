package policy

import "testing"

// The lending of a device to the computer: asked when not given, read
// strictly, and a person may only make it stricter where the computer
// imposes it.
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
	// Proposed by the computer, the person's choice applies.
}
