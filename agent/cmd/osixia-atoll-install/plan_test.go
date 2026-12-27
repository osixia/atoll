package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

const testRules = `! model
  pc105           Generic 105-key PC

! layout
  fr              French
  ch              German (Switzerland)
  us              English (US)

! variant
  bepo            fr: French (BEPO)
  fr              ch: French (Switzerland)
`

func planFixture(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	oldDMI, oldRules, oldZones := dmiDir, xkbRules, zoneinfo
	t.Cleanup(func() { dmiDir, xkbRules, zoneinfo = oldDMI, oldRules, oldZones })
	dmiDir, xkbRules, zoneinfo = filepath.Join(dir, "dmi"), filepath.Join(dir, "evdev.lst"), filepath.Join(dir, "zoneinfo")
	write(t, filepath.Join(dmiDir, "sys_vendor"), "Exemple\n")
	write(t, filepath.Join(dmiDir, "product_name"), "Portable 1\n")
	write(t, filepath.Join(dmiDir, "product_serial"), "A1\n")
	write(t, xkbRules, testRules)
	write(t, filepath.Join(zoneinfo, "Europe/Paris"), "TZif")
}

// stopOf is the stop of a plan not met: nothing written, never the disk.
func stopOf(t *testing.T, err error, kind installv1.StopKind, word string) {
	t.Helper()
	var s *stopError
	if !errors.As(err, &s) || s.Written || s.Kind != kind || !strings.Contains(s.Text, word) {
		t.Errorf("stop with %q: %v", word, err)
	}
}

func TestPlanChain(t *testing.T) {
	planFixture(t)
	asked := &enrollmentv1.InstallationPlan{StrengthenedChain: true}
	noKeys := chainFixture(t, "2", 1)
	noKeys.enroll = t.TempDir()
	for _, c := range []struct {
		chain chainPaths
		word  string
	}{
		{chainFixture(t, "2", 1), ""},
		{chainFixture(t, "1", 1), "TPM 2.0"},
		{chainFixture(t, "2", 0), "Setup Mode"},
		{noKeys, "clé d’installation"},
	} {
		strong, weaker := c.chain.strong()
		// Not asked, the installation goes on without it.
		for _, p := range []*enrollmentv1.InstallationPlan{nil, {Regional: &enrollmentv1.RegionalSettings{Language: "fr", TimeZone: "Europe/Paris", Keyboard: "fr"}}} {
			if err := checkPlan(p, strong, weaker); err != nil {
				t.Error(err)
			}
		}
		err := checkPlan(asked, strong, weaker)
		if c.word == "" {
			if err != nil {
				t.Error(err)
			}
			continue
		}
		stopOf(t, err, installv1.StopKind_STOP_KIND_PROTECTION, c.word)
	}
}

func TestPlanHardware(t *testing.T) {
	planFixture(t)
	for _, c := range []struct {
		manufacturer, model, serial string
		ok                          bool
	}{
		{"Exemple", "Portable 1", "", true},
		{"Exemple", "Portable 1", "A1", true},
		{"Exemple", "Portable 1", "A2", false},
		{"Exemple", "Portable", "", false},
		{"Autre", "Portable 1", "", false},
	} {
		err := checkPlan(&enrollmentv1.InstallationPlan{Hardware: &enrollmentv1.ExpectedHardware{
			Manufacturer: c.manufacturer, Model: c.model, SerialNumber: c.serial}}, true, "")
		if c.ok {
			if err != nil {
				t.Errorf("%+v: %v", c, err)
			}
			continue
		}
		stopOf(t, err, installv1.StopKind_STOP_KIND_HARDWARE, c.manufacturer+" "+c.model)
	}
	// A firmware that says nothing is not the computer expected.
	dmiDir = t.TempDir()
	stopOf(t, checkPlan(&enrollmentv1.InstallationPlan{Hardware: &enrollmentv1.ExpectedHardware{
		Manufacturer: "Exemple", Model: "Portable 1"}}, true, ""), installv1.StopKind_STOP_KIND_HARDWARE, "Exemple")
}

func TestPlanRegional(t *testing.T) {
	planFixture(t)
	check := func(l, z, k string) error {
		p := &enrollmentv1.InstallationPlan{Regional: &enrollmentv1.RegionalSettings{Language: l, TimeZone: z, Keyboard: k}}
		if c := planRegional(p); c.Disk != "" || c.Erase {
			t.Error("a plan chooses a disk")
		}
		return checkPlan(p, true, "")
	}
	for _, k := range []string{"fr", "fr+bepo", "ch+fr"} {
		if err := check("fr", "Europe/Paris", k); err != nil {
			t.Error(k, err)
		}
	}
	for _, c := range [][3]string{
		{"xx", "Europe/Paris", "fr"}, {"fr", "Europe/Nulle_part", "fr"}, {"fr", "Europe/Paris", "zz"},
		{"fr", "Europe/Paris", "fr+fr"}, {"fr", "Europe/Paris", "us+bepo"},
	} {
		stopOf(t, check(c[0], c[1], c[2]), installv1.StopKind_STOP_KIND_ORGANIZATION_FILE, "Contactez votre organisation")
	}
	// The list of keyboards unreadable: stopped, never taken as known.
	xkbRules = filepath.Join(t.TempDir(), "none")
	if check("fr", "Europe/Paris", "fr") == nil {
		t.Error("keyboard not checked")
	}
	if planRegional(nil) != nil || planRegional(&enrollmentv1.InstallationPlan{StrengthenedChain: true}) != nil {
		t.Error("settings without any asked")
	}
}

// The source of the updates goes to osixia-atoll-agent as its plan names
// it, reserved to root; nothing without, nor from one that does not check.
func TestKeepUpdateSource(t *testing.T) {
	root := authoritytest.Root(t, time.Now(), nil)
	for name, c := range map[string]struct {
		plan     *enrollmentv1.InstallationPlan
		kept, ok bool
	}{
		"no plan": {nil, false, true},
		"none":    {&enrollmentv1.InstallationPlan{StrengthenedChain: true}, false, true},
		"mirror":  {&enrollmentv1.InstallationPlan{Source: &enrollmentv1.SystemSource{Url: "https://miroir.example.org/atoll", AuthorityDer: root}}, true, true},
		"clear":   {&enrollmentv1.InstallationPlan{Source: &enrollmentv1.SystemSource{Url: "http://miroir.example.org/atoll", AuthorityDer: root}}, false, false},
	} {
		data := t.TempDir()
		if err := keepUpdateSource(data, c.plan); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		path := filepath.Join(data, installmedia.UpdateSourceFile)
		raw, err := os.ReadFile(path)
		if (err == nil) != c.kept {
			t.Errorf("%s: file: %v", name, err)
		}
		if !c.kept {
			continue
		}
		var got policy.UpdateSource
		if err := json.Unmarshal(raw, &got); err != nil || got.URL != c.plan.Source.Url || got.Validate() != nil {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", name, st, err)
		}
	}
}
