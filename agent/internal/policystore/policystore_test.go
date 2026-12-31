package policystore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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

// A setting that left the policy of a person is left out, the others kept,
// rather than refuse the start.
func TestSettingThatLeftThePolicy(t *testing.T) {
	dir := t.TempDir()
	mustOpen(t, dir)
	if err := os.WriteFile(filepath.Join(dir, peopleDir, "p1.json"), []byte(`{"defaultIslet":{"value":{"key":"travail"},"imposed":true},"keyboardLayout":{"value":"fr","imposed":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if e := mustOpen(t, dir).Effective("p1"); e.KeyboardLayout == nil || e.KeyboardLayout.Value != "fr" || !e.KeyboardLayout.Imposed {
		t.Fatalf("policy kept: %+v", e.KeyboardLayout)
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

func TestAdministratorChangesThenLiftsImposed(t *testing.T) {
	docs := map[string][2]string{
		"bootMinutes":     {`{"updateBootMinutes":{"value":12,"imposed":true}}`, `{"updateBootMinutes":{"value":3,"imposed":true}}`},
		"allImposed":      {`{"imposed":true,"export":{"value":false}}`, `{"export":{"value":false}}`},
		"inventoryNumber": {`{"inventoryNumber":{"value":"A-1","imposed":true}}`, `{"inventoryNumber":{"value":"B-2","imposed":true}}`},
		"isolation":       {`{"isolation":{"value":{"network":true},"imposed":true}}`, `{"isolation":{"value":{"network":false},"imposed":true}}`},
		"export":          {`{"export":{"value":false,"imposed":true}}`, `{"export":{"value":true,"imposed":true}}`},
		"updateReturn":    {`{"updateReturn":{"value":false,"imposed":true}}`, `{"updateReturn":{"value":true}}`},
		"import":          {`{"import":{"value":false,"imposed":true}}`, `{"import":{"value":true}}`},
	}
	for _, rule := range []string{policy.RuleDownloadDeferral, policy.RuleMaxAge, policy.RuleCheckHours, policy.RuleBootMinutes, policy.RuleInstallDays} {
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

// What the computer lets in before the opening and its forbidden modules:
// kept as imposed or by default; out of bounds, refused, in a write as in
// the file read at the start.
func TestComputerSettingsForm(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir)
	c := policy.Computer{
		BluetoothBeforeOpening: &policy.Setting[bool]{Value: false, Imposed: true},
		BlockedModules:         &policy.Setting[[]string]{Value: []string{"usb_storage"}, Imposed: true},
	}
	if _, err := s.SetComputer(c); err != nil {
		t.Fatal(err)
	}
	if got := mustOpen(t, dir).Computer(); got.BluetoothBeforeOpeningOn() || !slices.Equal(got.Modules(), []string{"usb_storage"}) || !got.BlockedModules.Imposed {
		t.Fatalf("after a restart %+v", got)
	}
	if _, err := s.SetComputer(policy.Computer{BlockedModules: &policy.Setting[[]string]{Value: []string{"usb\ninstall x /bin/sh"}, Imposed: true}}); err == nil {
		t.Fatal("a module out of bounds kept")
	}
	if err := os.WriteFile(filepath.Join(dir, "computer.json"), []byte(`{"blockedModules":{"value":["USB"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("a module out of bounds read")
	}
}

// A configuration that still forbids the USB before the opening starts, and
// serves the update services, without it, its other settings kept.
func TestUSBBeforeOpeningLeftTheComputer(t *testing.T) {
	dir := t.TempDir()
	mustOpen(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "computer.json"), []byte(`{"beforeOpening":{"value":{"usbOff":true},"imposed":true},"blockedModules":{"value":["usb_storage"],"imposed":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustOpen(t, dir).Computer(); !got.BluetoothBeforeOpeningOn() || !slices.Equal(got.Modules(), []string{"usb_storage"}) {
		t.Fatalf("at the start: %+v", got)
	}
	if got, _, err := ReadSystem(dir); err != nil || !slices.Equal(got.Modules(), []string{"usb_storage"}) {
		t.Fatalf("by the update services: %+v, %v", got, err)
	}
}

// The delay of the portal page, the interval of the automatic backups and
// the preparation of an update key left the configuration of the computer
// for the policy of the person: a configuration written before still
// starts, without them, and each person keeps her own.
func TestPersonLimitsLeftTheComputer(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "computer.json"), []byte(`{"adminMinutes":{"value":5},"portalMinutes":{"value":2},"backupHours":{"value":1},"prepareUpdateKey":{"value":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, dir)
	if c := s.Computer(); c.AdminDurationMinutes() != 5 || !reflect.DeepEqual(c, policy.Computer{AdminMinutes: &policy.Setting[int]{Value: 5}}) {
		t.Fatalf("configuration of the computer: %+v", c)
	}
	if p := s.Effective("p1"); p.PortalDurationMinutes() != 10 || p.BackupIntervalHours() != 24 || !p.SystemKeyAllowed() {
		t.Fatalf("an old setting of the computer reached a person: %+v", p)
	}
	var p1 policy.Policy
	if err := p1.SetLimit("portalMinutes", 3); err != nil {
		t.Fatal(err)
	}
	if err := p1.SetLimit("backupHours", 6); err != nil {
		t.Fatal(err)
	}
	p1.PrepareUpdateKey = &policy.Setting[bool]{Value: false, Imposed: true}
	if _, err := s.Set("p1", p1); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if p := s.Effective("p1"); p.PortalDurationMinutes() != 3 || p.BackupIntervalHours() != 6 || p.SystemKeyAllowed() {
		t.Fatalf("policy of p1 after a restart: %+v", p)
	}
	if p := s.Effective("p2"); p.PortalDurationMinutes() != 10 || p.BackupIntervalHours() != 24 || !p.SystemKeyAllowed() {
		t.Fatalf("policy of p1 given to p2: %+v", p)
	}
	if _, err := s.Set("p1", policy.Policy{PortalMinutes: &policy.Setting[int]{Value: 11}}); err == nil {
		t.Fatal("a delay out of its choices kept")
	}
}

// Locked by the MDM for everyone, the administrator does not change them.
func TestMDMLocksPersonLimits(t *testing.T) {
	s, _ := managedStore(t)
	if changed, err := s.InstallMDM(testAnchor, [][]byte{
		signed(t, policy.MDMPerson, "p1", 2, map[string]policy.Lock{"portalMinutes": policy.LockAll, "prepareUpdateKey": policy.LockAll},
			policy.Policy{PortalMinutes: &policy.Setting[int]{Value: 2}, PrepareUpdateKey: &policy.Setting[bool]{Value: false}}),
	}, nil, time.Now()); err != nil || !changed {
		t.Fatalf("install: %v %v", changed, err)
	}
	p := s.Effective("p1")
	if p.PortalDurationMinutes() != 2 || p.SystemKeyAllowed() || p.Locked["portalMinutes"] != policy.LockAll || p.Locked["prepareUpdateKey"] != policy.LockAll {
		t.Fatalf("policy of p1: %+v", p)
	}
	mine, err := s.Get("p1")
	if err != nil {
		t.Fatal(err)
	}
	longer := mine
	longer.PortalMinutes = &policy.Setting[int]{Value: 10, Imposed: true}
	if _, err := s.Set("p1", longer); err == nil {
		t.Fatal("the administrator lengthened a delay the MDM locks for everyone")
	}
	allowed := mine
	allowed.PrepareUpdateKey = nil
	if _, err := s.Set("p1", allowed); err == nil {
		t.Fatal("the administrator allowed a key the MDM forbids for everyone")
	}
	hours := mine
	if err := hours.SetLimit("backupHours", 3); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set("p1", hours); err != nil || s.Effective("p1").BackupIntervalHours() != 3 {
		t.Fatalf("a setting the MDM leaves refused: %v", err)
	}
}
