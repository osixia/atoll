package policy

import "testing"

// The rules of the updates: the defaults without a configuration, those
// given, checked, and the computer's alone.
func TestUpdates(t *testing.T) {
	if r := (Computer{}).Updates(); r != (UpdateRules{DownloadDeferral: DefaultUpdateDeferral, InstallDeferral: DefaultUpdateDeferral, MaxAge: DefaultUpdateMaxAge, CheckHours: DefaultUpdateCheckHours}) {
		t.Fatalf("defaults %+v", r)
	}
	p, err := ParseComputer([]byte(`{"updateDownloadDeferral":{"value":0},"updateInstallDeferral":{"value":3,"imposed":true},"updateMaxAge":{"value":14},"updateCheckHours":{"value":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := p.Updates(); r != (UpdateRules{DownloadDeferral: 0, InstallDeferral: 3, MaxAge: 14, CheckHours: 3}) {
		t.Fatalf("read %+v", r)
	}
	for _, bad := range []string{`{"updateDownloadDeferral":{"value":5}}`, `{"updateInstallDeferral":{"value":-1}}`, `{"updateMaxAge":{"value":0}}`, `{"updateMaxAge":{"value":365}}`, `{"updateCheckHours":{"value":2}}`} {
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
