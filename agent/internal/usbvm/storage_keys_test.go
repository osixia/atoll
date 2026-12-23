package usbvm

import (
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// The keys the VM reads are named anew at each change of the devices, the
// channel given before closed then; a keyboard is no key.
func TestStorageKeys(t *testing.T) {
	m := &Manager{Passes: allPass}
	key := &usbvmv1.Device{BusId: "1-2", Interfaces: []*usbvmv1.Interface{{Class: 8}}}
	if ids, _ := m.StorageKeys(); len(ids) != 0 {
		t.Fatalf("keys without the VM: %v", ids)
	}
	m.set(true, []*usbvmv1.Device{key, usbKeyboard("1-3", "keyboard")})
	first, changed := m.StorageKeys()
	if len(first) != 1 {
		t.Fatalf("keys: %v", first)
	}
	select {
	case <-changed:
		t.Fatal("told before a change")
	default:
	}
	m.set(true, []*usbvmv1.Device{key})
	select {
	case <-changed:
	default:
		t.Fatal("a change not told")
	}
	again, _ := m.StorageKeys()
	if len(again) != 1 || again[0] == first[0] {
		t.Fatalf("the same name after a change: %v %v", first, again)
	}
}
