package policy

import (
	"slices"
	"testing"
)

// The isolation: imposed groups, apart or on the computer, of the
// configuration of the computer only.
func TestIsolation(t *testing.T) {
	p, err := ParseComputer([]byte(`{"isolation":{"value":{"devices":false,"network":true},"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.IsolationNow(); len(got) != 2 || !got["network"] || got["devices"] {
		t.Fatalf("now: %v", got)
	}
	apart, computer := p.ImposedFunctionsNow()
	if !slices.Equal(apart, []string{"network"}) || !slices.Equal(computer, []string{"usb", "bluetooth"}) {
		t.Fatalf("functions: %v %v", apart, computer)
	}
	// Proposed only: the default, the person choosing.
	proposed, err := ParseComputer([]byte(`{"isolation":{"value":{"devices":true}}}`))
	if err != nil || proposed.IsolationNow() != nil || !proposed.IsolationDefaults()["devices"] {
		t.Fatalf("proposed: %v, %v", proposed.IsolationDefaults(), err)
	}
	if p.IsolationDefaults() != nil {
		t.Fatal("imposed taken as a default")
	}
	for _, bad := range []string{`{"isolation":{"value":{"usb":true},"imposed":true}}`,
		`{"isolation":{"value":{},"imposed":true}}`} {
		if _, err := ParseComputer([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := Parse([]byte(`{"isolation":{"value":{"devices":true}}}`)); err == nil {
		t.Fatal("the isolation in the policy of a person")
	}
}
