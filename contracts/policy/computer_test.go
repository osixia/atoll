package policy

import "testing"

// The settings of the computer: read, bounded, not loosened by a person.
func TestComputerSettings(t *testing.T) {
	p, err := Parse([]byte(`{"keyboardLayout":{"value":"fr+bepo"},"keyboardRepeat":{"value":{"repeat":true,"delay":800,"rate":20},"imposed":true},
		"pointerLeftHanded":{"value":true,"imposed":true},"pointerSpeed":{"value":-0.5},"naturalScroll":{"value":false},"pointerAcceleration":{"value":false},
		"powerProfile":{"value":"power-saver"},"voiceEnhancement":{"value":true},"reducedUsbAudio":{"value":true,"imposed":true},"screenOff":{"value":10,"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !p.PointerLeftHanded.Value || !Imposed(p.PointerLeftHanded, false) || Imposed(p.PointerSpeed, false) || p.KeyboardRepeat.Value.Delay != 800 || p.KeyboardLayout.Value != "fr+bepo" || p.PowerProfile.Value != "power-saver" {
		t.Fatalf("read %+v", p)
	}
	for _, bad := range []string{`{"keyboardLayout":{"value":"fr;rm"}}`, `{"keyboardRepeat":{"value":{"repeat":true,"delay":10,"rate":20}}}`,
		`{"pointerSpeed":{"value":3}}`, `{"keyboard":{"value":{"layout":"fr","repeat":true,"delay":600,"rate":25}}}`, `{"powerProfile":{"value":"Turbo!"}}`, `{"screenOff":{"value":7}}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// The rights on the private networks: only what is imposed off bounds;
// a person may take more away, never give back.
func TestVPNRights(t *testing.T) {
	if r := (Policy{}).VPNRightsNow(); !r.Manage || !r.Assign || !r.Connect {
		t.Fatal("rights without the policy")
	}
	p, err := Parse([]byte(`{"vpn":{"value":{"manage":false,"assign":true,"connect":true},"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := p.VPNRightsNow(); r.Manage || !r.Assign {
		t.Fatalf("imposed %+v", r)
	}
	if r := (Policy{VPN: &Setting[VPNRights]{Value: VPNRights{}}}).VPNRightsNow(); !r.Manage {
		t.Fatal("a right proposed off taken away")
	}
}
