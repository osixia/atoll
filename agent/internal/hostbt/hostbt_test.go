package hostbt

import (
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// started arms the pairing of device as Start does once BlueZ knows it and
// the rules accept it.
func started(a *Agent, device dbus.ObjectPath) {
	a.init()
	a.pairing[device] = &pairing{until: time.Now().Add(pairingFor)}
}

func ended(a *Agent, device dbus.ObjectPath) string {
	w := a.pairing[device]
	delete(a.pairing, device)
	if w == nil {
		return ""
	}
	return w.reason
}

// The agent accepts only the pairing the person started, for that device.
func TestAcceptsOnlyAskedPairing(t *testing.T) {
	a := &Agent{}
	h := handler{a}
	a.init()
	roam, other := dbus.ObjectPath("/org/bluez/hci0/dev_38_42_0B_0F_10_B0"), dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF")
	if h.RequestAuthorization(roam) == nil || h.AuthorizeService(roam, "") == nil {
		t.Fatal("a pairing no one asked for was accepted")
	}
	started(a, roam)
	if h.RequestAuthorization(roam) != nil || h.AuthorizeService(roam, "") != nil {
		t.Fatal("the pairing the person started was rejected")
	}
	if h.RequestAuthorization(other) == nil {
		t.Fatal("another device paired during the pairing of the first")
	}
	if reason := ended(a, roam); reason != "" {
		t.Fatalf("reason %q for an accepted pairing", reason)
	}
	if h.RequestAuthorization(roam) == nil {
		t.Fatal("the pairing was still accepted once ended")
	}
}

// A pairing the interface never ends stops being accepted.
func TestPairingExpires(t *testing.T) {
	a := &Agent{}
	a.init()
	device := dbus.ObjectPath("/org/bluez/hci0/dev_11_22_33_44_55_66")
	a.pairing[device] = &pairing{until: time.Now().Add(-time.Second)}
	if (handler{a}).RequestAuthorization(device) == nil {
		t.Fatal("an expired pairing was accepted")
	}
}

// A code, compared or typed, rejects the pairing with its reason.
func TestRejectsCodes(t *testing.T) {
	a := &Agent{}
	h := handler{a}
	keyboard := dbus.ObjectPath("/org/bluez/hci0/dev_11_22_33_44_55_66")
	started(a, keyboard)
	if h.RequestConfirmation(keyboard, 123456) == nil {
		t.Fatal("a code to compare was accepted without the person")
	}
	if reason := ended(a, keyboard); reason != needsCode {
		t.Fatalf("reason %q, want the code", reason)
	}
	if _, err := h.RequestPasskey(keyboard); err == nil {
		t.Fatal("a code was given")
	}
}

// Start refuses a malformed address and an agent that does not serve.
func TestStartRefuses(t *testing.T) {
	a := &Agent{}
	if err := a.Start(t.Context(), "38:42:0b:0f:10:b0"); err != errAddress {
		t.Fatalf("lower case address: %v", err)
	}
	if err := a.Start(t.Context(), "38:42:0B:0F:10:B0"); err != errNotNow {
		t.Fatalf("not registered: %v", err)
	}
}
