package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
	"google.golang.org/protobuf/proto"
)

func TestPlanOptions(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, err := range []error{
		newAuthority([]string{"-name", "Essai", path("ca.key")}),
		keygen([]string{path("sign.key")}),
		certify([]string{"-ca", path("ca.key"), "-pub", path("sign.pub"), "-name", "Essai", "-out", path("sign.crt")}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	regional := &enrollmentv1.RegionalSettings{Language: "fr", TimeZone: "Europe/Zurich", Keyboard: "ch+fr"}
	root := authoritytest.Root(t, time.Now(), nil)
	if err := os.WriteFile(path("racine.crt"), []byte(policy.AuthorityPEM(root)), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args []string
		plan *enrollmentv1.InstallationPlan
		ok   bool
	}{
		"none":  {nil, nil, true},
		"chain": {[]string{"-require-strengthened-chain"}, &enrollmentv1.InstallationPlan{StrengthenedChain: true}, true},
		"regional": {[]string{"-language", "fr", "-time-zone", "Europe/Zurich", "-keyboard", "ch+fr"},
			&enrollmentv1.InstallationPlan{Regional: regional}, true},
		"computer": {[]string{"-manufacturer", "Exemple", "-model", "Portable 1", "-serial-number", "A1"},
			&enrollmentv1.InstallationPlan{Hardware: &enrollmentv1.ExpectedHardware{Manufacturer: "Exemple", Model: "Portable 1", SerialNumber: "A1"}}, true},
		"source": {[]string{"-update-url", "https://miroir.example.org/atoll", "-update-authority", path("racine.crt")},
			&enrollmentv1.InstallationPlan{Source: &enrollmentv1.SystemSource{Url: "https://miroir.example.org/atoll", AuthorityDer: root}}, true},
		"source alone":     {[]string{"-update-url", "https://miroir.example.org/atoll"}, nil, false},
		"root alone":       {[]string{"-update-authority", path("racine.crt")}, nil, false},
		"source in clear":  {[]string{"-update-url", "http://miroir.example.org/atoll", "-update-authority", path("racine.crt")}, nil, false},
		"language alone":   {[]string{"-language", "fr"}, nil, false},
		"unknown language": {[]string{"-language", "xx", "-time-zone", "Europe/Zurich", "-keyboard", "fr"}, nil, false},
		"unknown zone":     {[]string{"-language", "fr", "-time-zone", "Europe/Zurrich", "-keyboard", "fr"}, nil, false},
		"serial alone":     {[]string{"-serial-number", "A1"}, nil, false},
	} {
		out := path(name)
		err := file(append([]string{"-key", path("sign.key"), "-certificate", path("sign.crt"), "-authority", path("ca.crt"), "-out", out}, c.args...))
		if !c.ok {
			if _, statErr := os.Stat(out); err == nil || !os.IsNotExist(statErr) {
				t.Errorf("%s: accepted", name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if f, err := orgfile.Accept(raw, time.Now()); err != nil || !proto.Equal(f.Plan, c.plan) {
			t.Errorf("%s: %v, %v", name, f, err)
		}
	}
}
