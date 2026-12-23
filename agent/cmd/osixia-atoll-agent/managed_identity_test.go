package main

import (
	"errors"
	"os"
	"slices"
	"testing"
)

func TestIsletRenderMembership(t *testing.T) {
	const name = "osixia-atoll-qemu-1"
	const grant = name + ":render.membership"
	for _, on := range []bool{true, false} {
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if !on {
			if err := root.WriteFile(grant, []byte("{}\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		groups, err := publishIsletGroups(root, name, on)
		if err != nil {
			t.Fatal(err)
		}
		_, err = root.Stat(grant)
		root.Close()
		if slices.Contains(groups, "render") != on || on && err != nil || !on && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("render=%v groups=%v: %v", on, groups, err)
		}
	}
}
