package policystore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

func TestOrganizationRevocationsSurviveReplacement(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, second := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	for _, org := range []policy.Organization{
		{Name: "First", RevokedKeys: []string{first}},
		{Name: "Second", RevokedKeys: []string{strings.ToUpper(first), second}},
		{},
	} {
		if _, err := s.SetOrganization(org); err != nil {
			t.Fatal(err)
		}
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Organization(); got.Name != "" || !slices.Equal(got.RevokedKeys, []string{strings.ToUpper(first), second}) {
		t.Fatalf("configuration after reopening: %+v", got)
	}
}

func setting(value string, imposed bool) *policy.Setting[string] {
	return &policy.Setting[string]{Value: value, Imposed: imposed}
}

// The policy of each person is kept, read again after a restart, and is
// the one that applies to them, the only one.
func TestSetAndReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	empty := s.Revision("p1")
	if changed, err := s.Set("p1", policy.Policy{KeyboardLayout: setting("fr", true)}); err != nil || !changed {
		t.Fatalf("person: %v %v", changed, err)
	}
	if changed, _ := s.Set("p1", policy.Policy{KeyboardLayout: setting("fr", true)}); changed {
		t.Fatal("the same policy changed")
	}
	revision := s.Revision("p1")
	if revision == empty || revision == "" {
		t.Fatal("revision unchanged")
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if e := again.Effective("p1"); e.KeyboardLayout.Value != "fr" || !e.KeyboardLayout.Imposed {
		t.Fatalf("effective after a restart %+v", e.KeyboardLayout)
	}
	if again.Revision("p1") != revision {
		t.Fatal("revision changed with a restart")
	}
	if e := again.Effective("p2"); e.KeyboardLayout != nil {
		t.Fatalf("another person %+v", e.KeyboardLayout)
	}
	info, err := os.Stat(filepath.Join(dir, "people"))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("people directory %v %v", info, err)
	}
	// Empty, the policy of the person goes.
	if _, err := again.Set("p1", policy.Policy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "people", "p1.json")); !os.IsNotExist(err) {
		t.Fatalf("file of the person left: %v", err)
	}
}

// The configuration of the computer is kept apart from the policies, read
// again after a restart, and changes the revision of every person.
func TestComputer(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision("p1")
	if changed, err := s.SetComputer(policy.Computer{PublicName: setting("PC-1", true)}); err != nil || !changed {
		t.Fatalf("computer: %v %v", changed, err)
	}
	if s.Revision("p1") == before {
		t.Fatal("revision unchanged")
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c := again.Computer(); c.PublicName.Value != "PC-1" || !c.PublicNameImposed() {
		t.Fatalf("after a restart %+v", c.PublicName)
	}
	if again.Effective("p1").KeyboardLayout != nil {
		t.Fatal("the computer in the policy of a person")
	}
	if _, err := again.SetOrganization(policy.Organization{Name: "Atelier"}); err != nil {
		t.Fatal(err)
	}
	if o := mustOpen(t, dir).Organization(); o.Name != "Atelier" {
		t.Fatalf("organisation after a restart %+v", o)
	}
	if _, err := again.SetOrganization(policy.Organization{Logo: "data:image/png;base64,AA=="}); err == nil {
		t.Fatal("a logo without a name kept")
	}
	if _, err := again.SetComputer(policy.Computer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "computer.json")); !os.IsNotExist(err) {
		t.Fatalf("file of the computer left: %v", err)
	}
	// The policy of the computer there was before, under the same name:
	// its settings of the computer alone kept.
	if err := os.WriteFile(filepath.Join(dir, "computer.json"), []byte(`{"defaultIslet":{"value":"debian"},"publicName":{"value":"PC-2"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := mustOpen(t, dir).Computer(); c.PublicName == nil || c.PublicName.Value != "PC-2" {
		t.Fatalf("policy of the computer before: %+v", c)
	}
	if err := os.WriteFile(filepath.Join(dir, "computer.json"), []byte(`{"publicName":{"value":" PC"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("an invalid configuration of the computer accepted")
	}
}

// Nothing invalid is kept.
func TestRefusals(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set("../p1", policy.Policy{}); err == nil {
		t.Fatal("invalid person accepted")
	}
	if _, err := s.Set("p1", policy.Policy{KeyboardLayout: setting("FR!", false)}); err == nil {
		t.Fatal("invalid keyboard kept")
	}
	if _, err := s.SetComputer(policy.Computer{PublicName: setting(" ", false)}); err == nil {
		t.Fatal("invalid name kept")
	}
}

// A file that does not read refuses the start rather than loosen.
func TestInvalidFileRefusesStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "people"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "people", "1000.json"), []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("invalid policy of a person accepted")
	}
	// Written before the settings of the computer left it: those alone are
	// left out, the rest kept strictly.
	if err := os.WriteFile(filepath.Join(dir, "people", "1000.json"), []byte(`{"publicName":{"value":"PC"},"isolation":{"value":{"usb":true}},"keyboardLayout":{"value":"fr"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil || s.Effective("1000").KeyboardLayout.Value != "fr" {
		t.Fatalf("policy written before: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "people", "1000.json"), []byte(`{"publicName":{"value":"PC"},"unknown":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("an unknown field accepted with a setting of the computer")
	}
}

func mustOpen(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVaultRemovalGuard(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	called := false
	if err := s.WithOptionalVault("p1", func() error { called = true; return nil }); err != nil || !called {
		t.Fatal(err)
	}
	if _, err := s.Set("p1", policy.Policy{Vault: &policy.Setting[bool]{Value: true, Imposed: true}}); err != nil {
		t.Fatal(err)
	}
	called = false
	if err := s.WithOptionalVault("p1", func() error { called = true; return nil }); err == nil || called {
		t.Fatal("required vault removed")
	}
	if err := s.WithOptionalVault("../p1", func() error { called = true; return nil }); err == nil || called {
		t.Fatal("invalid person accepted")
	}
}

// Without a MDM, nothing is above the administrator: what it imposed on the
// computer, by the administrator mode, the organization file or an import,
// it changes then lifts (ARCHITECTURE.md 8.2).
func TestAdministratorChangesThenLiftsImposed(t *testing.T) {
	docs := map[string][2]string{
		"bootMinutes":      {`{"updateBootMinutes":{"value":12,"imposed":true}}`, `{"updateBootMinutes":{"value":3,"imposed":true}}`},
		"prepareUpdateKey": {`{"prepareUpdateKey":{"value":false,"imposed":true}}`, `{"prepareUpdateKey":{"value":true,"imposed":true}}`},
		"allImposed":       {`{"imposed":true,"prepareUpdateKey":{"value":false}}`, `{"prepareUpdateKey":{"value":false}}`},
		"inventoryNumber":  {`{"inventoryNumber":{"value":"A-1","imposed":true}}`, `{"inventoryNumber":{"value":"B-2","imposed":true}}`},
		"isolation":        {`{"isolation":{"value":{"network":true},"imposed":true}}`, `{"isolation":{"value":{"network":false},"imposed":true}}`},
		"export":           {`{"export":{"value":false,"imposed":true}}`, `{"export":{"value":true,"imposed":true}}`},
		"import":           {`{"import":{"value":false,"imposed":true}}`, `{"import":{"value":true}}`},
	}
	for _, rule := range []string{policy.RuleDownloadDeferral, policy.RuleInstallDeferral, policy.RuleMaxAge, policy.RuleCheckHours, policy.RuleBootMinutes} {
		var before, after policy.Computer
		setting, choices := before.UpdateRule(rule)
		*setting = &policy.Setting[int]{Value: choices[0], Imposed: true}
		setting, _ = after.UpdateRule(rule)
		*setting = &policy.Setting[int]{Value: choices[1], Imposed: true}
		docs[rule] = [2]string{mustJSON(t, before), mustJSON(t, after)}
	}
	for name, rule := range (policy.Computer{}).Limits() {
		var before, after policy.Computer
		if err := before.SetLimit(name, rule.Choices[0]); err != nil {
			t.Fatal(err)
		}
		before.Imposed = true
		if err := after.SetLimit(name, rule.Choices[1]); err != nil {
			t.Fatal(err)
		}
		docs[name] = [2]string{mustJSON(t, before), mustJSON(t, after)}
	}
	for name, doc := range docs {
		dir := t.TempDir()
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		var steps [2]policy.Computer
		for i, raw := range doc {
			if steps[i], err = policy.ParseComputer([]byte(raw)); err != nil {
				t.Fatal(name, err)
			}
		}
		if _, err = s.SetComputer(steps[0]); err != nil {
			t.Fatal(name, err)
		}
		if s, err = Open(dir); err != nil || !reflect.DeepEqual(s.Computer(), steps[0]) {
			t.Fatal(name, "imposed value not kept", err)
		}
		if changed, err := s.SetComputer(steps[1]); err != nil || !changed {
			t.Fatal(name, "administrator could not change an imposed value", err)
		}
		if changed, err := s.SetComputer(policy.Computer{}); err != nil || !changed {
			t.Fatal(name, "administrator could not lift an imposed value", err)
		}
		if s, err = Open(dir); err != nil || !reflect.DeepEqual(s.Computer(), policy.Computer{}) {
			t.Fatal(name, "lifted value came back", err)
		}
	}
}

func mustJSON(t *testing.T, c policy.Computer) string {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// What the computer lets in before the opening, its USB fallback and its
// forbidden modules: kept as imposed or by default; out of bounds,
// refused; in their former form, left out rather than refuse the start,
// but out of bounds in their form, still refused.
func TestComputerReformedSettings(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir)
	c := policy.Computer{
		BeforeOpening:  &policy.Setting[policy.BeforeOpening]{Value: policy.BeforeOpening{BluetoothOff: true}, Imposed: true},
		USBFallbackOff: &policy.Setting[bool]{Value: true},
		BlockedModules: &policy.Setting[[]string]{Value: []string{"usb_storage"}, Imposed: true},
	}
	if _, err := s.SetComputer(c); err != nil {
		t.Fatal(err)
	}
	if got := mustOpen(t, dir).Computer(); got.BluetoothBeforeOpening() || got.USBFallback() || !slices.Equal(got.Modules(), []string{"usb_storage"}) || !got.BlockedModules.Imposed || got.USBFallbackOff.Imposed {
		t.Fatalf("after a restart %+v", got)
	}
	if _, err := s.SetComputer(policy.Computer{BlockedModules: &policy.Setting[[]string]{Value: []string{"usb\ninstall x /bin/sh"}, Imposed: true}}); err == nil {
		t.Fatal("a module out of bounds kept")
	}
	if err := os.WriteFile(filepath.Join(dir, "computer.json"), []byte(`{"publicName":{"value":"PC-2"},"beforeOpening":{"usbOff":true},"usbFallbackOff":true,"blockedModules":["usb_storage"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustOpen(t, dir).Computer(); !reflect.DeepEqual(got, policy.Computer{PublicName: &policy.Setting[string]{Value: "PC-2"}}) {
		t.Fatalf("former form %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "computer.json"), []byte(`{"usbFallbackOff":true,"blockedModules":{"value":["USB"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("a module out of bounds read")
	}
}
