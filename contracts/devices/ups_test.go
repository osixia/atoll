package devices

import "testing"

func TestIsUPS(t *testing.T) {
	ups := []byte{0x05, 0x84, 0x09, 0x04, 0xa1, 0x01, 0xc0}
	keyboard := []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0xc0}
	for name, c := range map[string]struct {
		rd   []byte
		want bool
	}{
		"UPS":                       {ups, true},
		"keyboard":                  {keyboard, false},
		"UPS after a keyboard":      {append(append([]byte{}, keyboard...), ups...), true},
		"usage with its page":       {[]byte{0x0b, 0x04, 0x00, 0x84, 0x00, 0xa1, 0x01}, true},
		"cut short after":           {append(append([]byte{}, ups...), 0x26, 0x01), true},
		"cut short before":          {ups[:3], false},
		"behind a long item":        {append([]byte{0xfe, 0x01, 0x00, 0x00}, ups...), true},
		"long item without its end": {[]byte{0xfe}, false},
		"empty":                     {nil, false},
	} {
		if got := IsUPS(c.rd); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestWithUPS(t *testing.T) {
	for _, kind := range []string{KindOther, KindStorage, KindCamera, KindSmartcard, KindPrinter, KindUnknown} {
		if got := WithUPS(kind, true); got != KindUPS {
			t.Errorf("%s: %s", kind, got)
		}
	}
	for _, kind := range []string{KindUnreadable, KindNetwork, KindKeyboard} {
		if got := WithUPS(kind, true); got != kind {
			t.Errorf("%s: %s", kind, got)
		}
	}
	if WithUPS(KindOther, false) != KindOther {
		t.Error("not a UPS")
	}
	if toIslets, refusal := Admitted(KindUPS, false); toIslets || refusal != "" {
		t.Error("a UPS serves the computer")
	}
}
