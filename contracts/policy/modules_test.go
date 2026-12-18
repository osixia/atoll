package policy

import (
	"strings"
	"testing"
)

func TestValidateBlockedModules(t *testing.T) {
	for _, ok := range [][]string{nil, {"usb_storage"}, {"usb-storage", "firewire_core"}} {
		if err := (Computer{BlockedModules: &Setting[[]string]{Value: ok}}).Validate(); err != nil {
			t.Fatalf("%v: %v", ok, err)
		}
	}
	long := make([]string, MaxBlockedModules+1)
	for i := range long {
		long[i] = "m" + strings.Repeat("a", i%60) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	for _, bad := range [][]string{{""}, {"USB"}, {"usb storage"}, {"usb\ninstall"}, {"é"}, {strings.Repeat("a", 65)}, {"usb-storage", "usb_storage"}, long} {
		if err := (Computer{BlockedModules: &Setting[[]string]{Value: bad}}).Validate(); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
