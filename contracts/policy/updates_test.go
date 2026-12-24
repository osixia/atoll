package policy

import "testing"

// The rules of the updates: the defaults without a configuration, those
// given, checked, and the computer's alone.
func TestUpdates(t *testing.T) {
	if r := (Computer{}).Updates(); r != (UpdateRules{DownloadDeferral: DefaultUpdateDeferral, MaxAge: DefaultUpdateMaxAge, CheckHours: DefaultUpdateCheckHours}) {
		t.Fatalf("defaults %+v", r)
	}
	p, err := ParseComputer([]byte(`{"updateDownloadDeferral":{"value":3,"imposed":true},"updateMaxAge":{"value":14},"updateCheckHours":{"value":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := p.Updates(); r != (UpdateRules{DownloadDeferral: 3, MaxAge: 14, CheckHours: 3}) {
		t.Fatalf("read %+v", r)
	}
	for _, bad := range []string{`{"updateDownloadDeferral":{"value":5}}`, `{"updateDownloadDeferral":{"value":-1}}`, `{"updateInstallDeferral":{"value":3}}`, `{"updateMaxAge":{"value":0}}`, `{"updateMaxAge":{"value":365}}`, `{"updateCheckHours":{"value":2}}`} {
		if _, err := ParseComputer([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := Parse([]byte(`{"updateMaxAge":{"value":14}}`)); err == nil {
		t.Fatal("a rule of the computer in the policy of a person")
	}
}

// The choice of downloading automatically: imposed, the policy's; else the
// person's once chosen; else the proposal; else automatically.

// The delay to restart: none without a setting, only the choices offered.
func TestUpdateInstallDays(t *testing.T) {
	if (Computer{}).InstallDays() != 0 {
		t.Fatal("a delay without a setting")
	}
	for raw, want := range map[string]int{`0`: 0, `1`: 1, `30`: 30, `2`: -1, `-1`: -1, `31`: -1, `1.5`: -1, `"7"`: -1} {
		p, err := ParseComputer([]byte(`{"updateInstallDays":{"value":` + raw + `}}`))
		if (err == nil) != (want >= 0) || err == nil && p.InstallDays() != want {
			t.Errorf("%s: %d, %v", raw, p.InstallDays(), err)
		}
	}
	if _, err := Parse([]byte(`{"updateInstallDays":{"value":7}}`)); err == nil {
		t.Fatal("a rule of the computer in the policy of a person")
	}
}

func TestUpdateBootMinutes(t *testing.T) {
	var p Computer
	if p.BootMinutes() != 5 {
		t.Fatal("missing default")
	}
	s, choices := p.UpdateRule(RuleBootMinutes)
	if s == nil || len(choices) != 14 {
		t.Fatal(choices)
	}
	for n := 0; n <= 16; n++ {
		*s = &Setting[int]{Value: n}
		if ok := p.Validate() == nil; ok != (n >= 2 && n <= 15) {
			t.Fatalf("minutes %d accepted: %v", n, ok)
		}
		if n >= 2 && n <= 15 && (p.BootMinutes() != n || choices[n-2] != n) {
			t.Fatal(n)
		}
	}
	for _, raw := range []string{`{"updateBootMinutes":{"value":-1}}`, `{"updateBootMinutes":{"value":0}}`, `{"updateBootMinutes":{"value":5.5}}`, `{"updateBootMinutes":{"value":16}}`} {
		if _, err := ParseComputer([]byte(raw)); err == nil {
			t.Fatal(raw)
		}
	}
}

func TestReturnAllowed(t *testing.T) {
	for doc, want := range map[string]bool{`{}`: true, `{"updateReturn":{"value":true}}`: true, `{"updateReturn":{"value":false,"imposed":true}}`: false} {
		c, err := ParseComputer([]byte(doc))
		if err != nil || c.ReturnAllowed() != want {
			t.Errorf("%s: %v, %v", doc, c.ReturnAllowed(), err)
		}
	}
	if _, err := ParseComputer([]byte(`{"updateReturn":{"value":"no"}}`)); err == nil {
		t.Error("accepted a value of another type")
	}
}
