package devices

import (
	"slices"
	"testing"
)

// fidoDescriptor is the report descriptor of the FIDO function of a
// security key.
var fidoDescriptor = []byte{
	0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01,
	0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
	0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
	0xc0,
}

// keyboardDescriptor is the start of a boot keyboard: page 1, usage 6.
var keyboardDescriptor = []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x81, 0x02, 0xc0}

func TestIsFIDO(t *testing.T) {
	if !IsFIDO(fidoDescriptor) {
		t.Fatal("FIDO function not recognized")
	}
	withID := append([]byte{0x85, 0x01}, fidoDescriptor...)
	twice := append(slices.Clone(fidoDescriptor), keyboardDescriptor...)
	for name, rd := range map[string][]byte{
		"keyboard":        keyboardDescriptor,
		"report number":   withID,
		"with keyboard":   twice,
		"cut":             fidoDescriptor[:len(fidoDescriptor)-1],
		"cut in an item":  fidoDescriptor[:2],
		"long item":       append([]byte{0xfe, 0x00, 0x00}, fidoDescriptor...),
		"empty":           nil,
		"closes too much": append(slices.Clone(fidoDescriptor), 0xc0),
	} {
		if IsFIDO(rd) {
			t.Errorf("%s: taken for a FIDO function", name)
		}
	}
}

// Only what a security key does is shown as one, and no rule knows that kind.
func TestShownKind(t *testing.T) {
	for kind, want := range map[string]string{KindOther: KindSecurityKey, KindSmartcard: KindSecurityKey, KindKeyboard: KindSecurityKey,
		KindStorage: KindStorage, KindNetwork: KindNetwork, KindCamera: KindCamera, KindDock: KindDock, KindUnknown: KindUnknown} {
		if got := ShownKind(kind, true); got != want {
			t.Errorf("%s with FIDO: %s, want %s", kind, got, want)
		}
		if got := ShownKind(kind, false); got != kind {
			t.Errorf("%s without FIDO: %s", kind, got)
		}
	}
	if slices.Contains(HardenedKinds, KindKey(BusUSB, KindSecurityKey)) {
		t.Error("a rule names the kind shown")
	}
	if toIslets, refusal := Admitted(KindSecurityKey, false); toIslets || refusal == "" {
		t.Error("the kind shown decides")
	}
}

func TestRefKind(t *testing.T) {
	ref := Ref{Bus: BusUSB, Identity: "usb:1234:5678:A1", Name: "Rouge"}
	for _, kind := range append([]string{""}, ShownKinds...) {
		ref.Kind = kind
		if err := (Rules{Deny: []Ref{ref}}).Validate(); err != nil {
			t.Errorf("%q: %v", kind, err)
		}
		// The kind kept never decides.
		if (Rules{Deny: []Ref{ref}}).Reason(KindStorage, BusUSB, "usb:1234:5678:A1") == "" || (Rules{Allow: []Ref{ref}}).Reason(KindStorage, BusUSB, "usb:1234:5678:A1") != "" {
			t.Errorf("%q changes the decision", kind)
		}
	}
	ref.Kind = "fantaisie"
	if (Rules{Allow: []Ref{ref}}).Validate() == nil {
		t.Error("unknown kind kept")
	}
}
