package uevent

import "testing"

func TestMatches(t *testing.T) {
	msg := []byte("add@/devices/pci0000:00/usb1/1-2/1-2:1.0/input/input5\x00ACTION=add\x00SUBSYSTEM=input\x00SEQNUM=12\x00")
	for _, c := range []struct {
		subsystems []string
		want       bool
	}{
		{nil, true},
		{[]string{"input"}, true},
		{[]string{"usb", "input"}, true},
		{[]string{"usb"}, false},
		{[]string{"inpu"}, false},
	} {
		if got := Matches(msg, c.subsystems); got != c.want {
			t.Errorf("%v: %v", c.subsystems, got)
		}
	}
	// Truncated, or without a subsystem: nothing.
	for _, m := range []string{"", "add@/x", "add@/x\x00SUBSYSTEM", "add@/x\x00SUBSYSTEM=input"} {
		if Matches([]byte(m), []string{"input"}) != (m == "add@/x\x00SUBSYSTEM=input") {
			t.Errorf("%q", m)
		}
	}
}
