package policystore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

const computerVPNSetting = `{"value":{"name":"Siège","type":"wireguard","endpoint":"vpn.example.org:51820","serverKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowedIps":["0.0.0.0/0"],"dns":["10.0.0.53"]},"imposed":true}`

// Beside a setting a later version wrote, those this version knows all
// stay: the private network of the computer above all, without which it
// would go out directly.
func TestComputerSettingsKeptBesideUnknown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, computerFile)
	if err := os.WriteFile(path, []byte(`{"computerVpn":`+computerVPNSetting+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	want := mustOpen(t, dir).Computer()
	if want.ComputerVPN == nil {
		t.Fatal("no private network of the computer")
	}
	if err := os.WriteFile(path, []byte(`{"computerVpn":`+computerVPNSetting+`,"later":{"value":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustOpen(t, dir).Computer(); !reflect.DeepEqual(got, want) {
		t.Fatalf("beside a setting not known: %+v, want %+v", got, want)
	}
	if got, _, err := ReadSystem(dir); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("by the update services: %+v, %v", got, err)
	}
}

// A setting this version knows, whichever, is never left out for its
// value: the file is refused, beside an unknown setting or not.
func TestComputerSettingNeverLeftOut(t *testing.T) {
	names := settingNames(reflect.TypeFor[policy.Computer]())
	if len(names) != reflect.TypeFor[policy.Computer]().NumField() {
		t.Fatalf("settings without a name: %v", names)
	}
	for _, name := range names {
		for _, extra := range []string{"", "later"} {
			dir := t.TempDir()
			fields := map[string]any{name: "not a setting"}
			if extra != "" {
				fields[extra] = 1
			}
			data, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, computerFile), data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(dir); err == nil {
				t.Errorf("%s left out beside %q", name, extra)
			}
		}
	}
}
