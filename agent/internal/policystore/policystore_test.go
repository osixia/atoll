package policystore

import (
	"os"
	"path/filepath"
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

func TestComputerBootMinutes(t *testing.T) {
	d := t.TempDir()
	s, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	local := policy.Computer{UpdateBootMinutes: &policy.Setting[int]{Value: 3}}
	if _, err = s.SetComputerLocally(local); err != nil {
		t.Fatal(err)
	}
	c, err := policy.ParseComputer([]byte(`{"updateBootMinutes":{"value":12,"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetComputer(c); err != nil {
		t.Fatal(err)
	}
	s, err = Open(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []policy.Computer{local, {}, {UpdateBootMinutes: &policy.Setting[int]{Value: 12}}} {
		if _, err = s.SetComputerLocally(bad); err == nil {
			t.Fatal("local override of imposed delay")
		}
	}
	if s.Computer().BootMinutes() != 12 {
		t.Fatal("lost imposed delay")
	}
}

func TestComputerLimitsResistLocalReplacement(t *testing.T) {
	for name, rule := range (policy.Computer{}).Limits() {
		dir := t.TempDir()
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		var c policy.Computer
		if err := c.SetLimit(name, rule.Choices[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetComputerLocally(c); err != nil {
			t.Fatal(err)
		}
		imposed := c
		imposed.Imposed = true
		if _, err := s.SetComputer(imposed); err != nil {
			t.Fatal(err)
		}
		s, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		changed := c
		if err := changed.SetLimit(name, rule.Choices[1]); err != nil {
			t.Fatal(err)
		}
		changed.Imposed = true
		for _, bad := range []policy.Computer{{}, c, changed} {
			if _, err := s.SetComputerLocally(bad); err == nil {
				t.Fatalf("local replacement of %s", name)
			}
		}
		if _, err := s.SetComputer(c); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSystemKeyPolicy(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil || !s.Computer().SystemKeyAllowed() {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"prepareUpdateKey":{"value":false,"imposed":true}}`, `{"imposed":true,"prepareUpdateKey":{"value":false}}`} {
		c, err := policy.ParseComputer([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.SetComputer(c); err != nil {
			t.Fatal(err)
		}
		s, err = Open(dir)
		if err != nil || s.Computer().SystemKeyAllowed() {
			t.Fatal(err)
		}
		for _, bad := range []policy.Computer{{}, {PrepareUpdateKey: &policy.Setting[bool]{Value: true}}, {PrepareUpdateKey: &policy.Setting[bool]{Value: false}}} {
			if _, err := s.SetComputerLocally(bad); err == nil {
				t.Fatal("local policy bypass")
			}
		}
	}
}

func TestUpdateRulesStayImposed(t *testing.T) {
	for _, rule := range []string{policy.RuleDownloadDeferral, policy.RuleInstallDeferral, policy.RuleMaxAge, policy.RuleCheckHours, policy.RuleBootMinutes} {
		s, err := Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		var c policy.Computer
		setting, choices := c.UpdateRule(rule)
		*setting = &policy.Setting[int]{Value: choices[0], Imposed: true}
		if _, err := s.SetComputer(c); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetComputerLocally(policy.Computer{}); err == nil {
			t.Fatal("removed", rule)
		}
		*setting = &policy.Setting[int]{Value: choices[1], Imposed: true}
		if _, err := s.SetComputerLocally(c); err == nil {
			t.Fatal("changed", rule)
		}
	}
}
