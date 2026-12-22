package system

import (
	"strings"
	"testing"
)

func TestSetuidInventory(t *testing.T) {
	kept := "4754 /usr/lib/dbus-1.0/dbus-daemon-launch-helper\n"
	if err := checkSetuid(kept); err != nil {
		t.Fatal(err)
	}
	if err := checkSetuid(""); err != nil {
		t.Fatalf("none: %v", err)
	}
	for name, list := range map[string]string{
		"new program":  kept + "4755 /usr/bin/newprogram\n",
		"bit not off":  kept + "4755 /usr/bin/su\n",
		"other mode":   "4755 /usr/lib/dbus-1.0/dbus-daemon-launch-helper\n",
		"setgid added": "6754 /usr/lib/dbus-1.0/dbus-daemon-launch-helper\n",
		"fuse kept":    kept + "4755 /usr/bin/fusermount3\n",
		"malformed":    "/usr/bin/su\n",
	} {
		if err := checkSetuid(list); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSetuidDroppedNotKept(t *testing.T) {
	steps := dropSetuidSteps("/work/tree")
	if len(steps) != 1 || strings.Join(steps[0][:3], " ") != "chmod u-s,g-s --" || len(steps[0]) != 3+len(setuidDropped) {
		t.Fatal(steps)
	}
	for _, p := range setuidDropped {
		if _, ok := setuidKept[p]; ok || !strings.HasPrefix(p, "/usr/") {
			t.Errorf("%s: kept or outside /usr", p)
		}
		if !strings.Contains(strings.Join(steps[0], " "), "/work/tree"+p) {
			t.Errorf("%s: not in the tree", p)
		}
	}
}
