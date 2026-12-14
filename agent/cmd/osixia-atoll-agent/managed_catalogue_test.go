package main

import (
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
)

// 3D comes from the wish of the verified manifest, for Linux only, and only
// where the computer has a render node.
func TestManagedRender3D(t *testing.T) {
	for _, c := range []struct {
		system     string
		wish, node bool
		want       bool
	}{
		{"linux", true, true, true},
		{"linux", false, true, false},
		{"linux", true, false, false},
		{"windows", true, true, false},
		{"windows", false, true, false},
	} {
		m := isletfile.Manifest{System: c.system, Architecture: "amd64", Wishes: isletfile.Wishes{Graphics3D: c.wish}}
		if got := managedRender3D(m, c.node); got != c.want {
			t.Errorf("%s, wish %v, render node %v: 3D %v", c.system, c.wish, c.node, got)
		}
	}
}
