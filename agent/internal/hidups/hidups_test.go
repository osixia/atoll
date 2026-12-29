package hidups

import (
	"bytes"
	"testing"
)

// descriptor is an invented UPS: report 1, input, its status bits; report 2,
// feature, its charge and its time left; report 3, feature, its capacities.
var descriptor = []byte{
	0x05, 0x84, 0x09, 0x04, 0xa1, 0x01,
	0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
	0x85, 0x01, 0x95, 0x05,
	0x05, 0x85, 0x09, 0xd0, 0x09, 0x44, 0x09, 0x45, 0x09, 0x46, 0x09, 0x42, 0x81, 0x02,
	0x95, 0x01, 0x05, 0x84, 0x09, 0x69, 0x81, 0x02,
	0x95, 0x02, 0x81, 0x01, // padding
	0x85, 0x02, 0x05, 0x85, 0x75, 0x08, 0x95, 0x01, 0x26, 0xff, 0x00, 0x09, 0x66, 0xb1, 0x02,
	0x75, 0x10, 0x27, 0xff, 0xff, 0x00, 0x00, 0x09, 0x68, 0xb1, 0x02,
	0x85, 0x03, 0x75, 0x08, 0x09, 0x2c, 0xb1, 0x02, 0x09, 0x67, 0xb1, 0x02,
	0xc0,
}

func TestState(t *testing.T) {
	l, ok := Parse(descriptor)
	if !ok {
		t.Fatal("not parsed")
	}
	if f := l.Features(); len(f) != 2 || f[2] != 4 || f[3] != 3 {
		t.Fatalf("features %v", f)
	}
	v := Values{}
	if s := v.State(); s.OnMains || s.OnBattery || s.Percentage != -1 || s.Critical {
		t.Fatalf("before any report: %+v", s)
	}
	l.Input(v, []byte{1, 0b000011}) // mains, charging
	l.Feature(v, 2, []byte{2, 80, 0x08, 0x07})
	if s := v.State(); s != (State{OnMains: true, Percentage: 80, Minutes: 30, Charging: true}) {
		t.Fatalf("on mains: %+v", s)
	}
	l.Input(v, []byte{1, 0b010100}) // discharging, under its own limit
	if s := v.State(); s != (State{OnBattery: true, Percentage: 80, Minutes: 30}) {
		t.Fatalf("power cut: %+v", s)
	}
	l.Input(v, []byte{1, 0b110100}) // shutdown imminent
	if !v.State().Critical {
		t.Fatal("not critical")
	}
	// Capacities that are not in percent.
	l.Feature(v, 3, []byte{3, 0, 160})
	if s := v.State(); s.Percentage != 50 {
		t.Fatalf("capacity: %+v", s)
	}
	// Its own limit counts without a charge.
	delete(v, usageRemaining)
	l.Input(v, []byte{1, 0b010100})
	if s := v.State(); s.Percentage != -1 || !s.Critical {
		t.Fatalf("without a charge: %+v", s)
	}
}

// Some UPS declare all their values constant.
func TestValuesDeclaredConstant(t *testing.T) {
	constant := bytes.ReplaceAll(bytes.ReplaceAll(descriptor, []byte{0x81, 0x02}, []byte{0x81, 0x83}), []byte{0xb1, 0x02}, []byte{0xb1, 0x03})
	l, ok := Parse(constant)
	if !ok {
		t.Fatal("not parsed")
	}
	v := Values{}
	l.Input(v, []byte{1, 0b000100})
	l.Feature(v, 2, []byte{2, 80, 0x08, 0x07})
	if s := v.State(); s != (State{OnBattery: true, Percentage: 80, Minutes: 30}) {
		t.Fatalf("%+v", s)
	}
}

func TestReportsShortOrOfOthers(t *testing.T) {
	l, _ := Parse(descriptor)
	v := Values{}
	l.Input(v, nil)
	l.Input(v, []byte{1})
	l.Input(v, []byte{9, 0xff})
	l.Feature(v, 2, nil)
	l.Feature(v, 2, []byte{2})
	if len(v) != 0 {
		t.Fatalf("values %v", v)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(descriptor, []byte{1, 0xff})
	f.Add([]byte{0x05, 0x85, 0x19, 0x00, 0x29, 0xff, 0x75, 0x20, 0x96, 0xff, 0xff, 0x81, 0x02}, []byte{0})
	f.Fuzz(func(t *testing.T, rd, report []byte) {
		l, ok := Parse(rd)
		if !ok {
			return
		}
		v := Values{}
		l.Input(v, report)
		for number, size := range l.Features() {
			if size < 1 || size > maxReportBytes+1 {
				t.Fatalf("size %d", size)
			}
			l.Feature(v, number, report)
		}
		if s := v.State(); s.Percentage < -1 || s.Percentage > 100 || s.Minutes < 0 || s.Minutes > maxMinutes || s.OnMains && s.OnBattery {
			t.Fatalf("%+v", s)
		}
	})
}
