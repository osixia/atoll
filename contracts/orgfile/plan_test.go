package orgfile

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestPlan(t *testing.T) {
	ca, signer := authority(t)
	regional := func(l, z, k string) *enrollmentv1.InstallationPlan {
		return &enrollmentv1.InstallationPlan{Regional: &enrollmentv1.RegionalSettings{Language: l, TimeZone: z, Keyboard: k}}
	}
	hardware := func(manufacturer, model, serial string) *enrollmentv1.InstallationPlan {
		return &enrollmentv1.InstallationPlan{Hardware: &enrollmentv1.ExpectedHardware{Manufacturer: manufacturer, Model: model, SerialNumber: serial}}
	}
	root := authoritytest.Root(t, time.Now(), nil)
	source := func(url string, authority []byte) *enrollmentv1.InstallationPlan {
		return &enrollmentv1.InstallationPlan{Source: &enrollmentv1.SystemSource{Url: url, AuthorityDer: authority}}
	}
	for name, c := range map[string]struct {
		plan *enrollmentv1.InstallationPlan
		ok   bool
	}{
		"source":              {source("https://miroir.example.org/atoll", root), true},
		"source in clear":     {source("http://miroir.example.org/atoll", root), false},
		"source by address":   {source("https://192.0.2.1/atoll", root), false},
		"source with a login": {source("https://lucie@miroir.example.org/atoll", root), false},
		"source alone":        {source("https://miroir.example.org/atoll", nil), false},
		"source of no server": {source("", root), false},
		"not a certificate":   {source("https://miroir.example.org/atoll", []byte("x")), false},
		"none":                {nil, true},
		"empty":               {&enrollmentv1.InstallationPlan{}, false},
		"chain":               {&enrollmentv1.InstallationPlan{StrengthenedChain: true}, true},
		"regional":            {regional("fr", "Europe/Paris", "ch+fr"), true},
		"no language":         {regional("", "Europe/Paris", "fr"), false},
		"no zone":             {regional("fr", "", "fr"), false},
		"no keyboard":         {regional("fr", "Europe/Paris", ""), false},
		"zone climbs":         {regional("fr", "Europe/../../etc/shadow", "fr"), false},
		"absolute zone":       {regional("fr", "/etc/shadow", "fr"), false},
		"keyboard injected":   {regional("fr", "Europe/Paris", "fr\"\nX=1"), false},
		"no variant":          {regional("fr", "Europe/Paris", "fr+"), false},
		"model":               {hardware("Exemple", "Portable 1", ""), true},
		"computer":            {hardware("Exemple", "Portable 1", "A1"), true},
		"serial alone":        {hardware("", "", "A1"), false},
		"no model":            {hardware("Exemple", "", ""), false},
		"untrimmed":           {hardware("Exemple ", "Portable 1", ""), false},
		"control":             {hardware("Exemple", "Portable\n1", ""), false},
		"long":                {hardware("Exemple", strings.Repeat("a", 129), ""), false},
	} {
		// With an MDM as without.
		for _, m := range []*enrollmentv1.Mdm{nil, mdm(t)} {
			raw, err := Sign(&enrollmentv1.Organization{Authorities: named(ca), Mdm: m, Plan: c.plan}, signer, now)
			if (err == nil) != c.ok {
				t.Errorf("%s: %v", name, err)
			}
			if err != nil {
				continue
			}
			if f, err := Read(raw, now); err != nil || !proto.Equal(f.Plan, c.plan) {
				t.Errorf("%s: read %v, %v", name, f, err)
			}
		}
	}
}

// What a later version would add to the plan, well signed, refuses the
// file: never installed without it.
func TestPlanNotUnderstood(t *testing.T) {
	ca, signer := authority(t)
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	for name, add := range map[string]func(*enrollmentv1.InstallationPlan){
		"plan":     func(p *enrollmentv1.InstallationPlan) { p.ProtoReflect().SetUnknown(unknown) },
		"regional": func(p *enrollmentv1.InstallationPlan) { p.Regional.ProtoReflect().SetUnknown(unknown) },
		"hardware": func(p *enrollmentv1.InstallationPlan) { p.Hardware.ProtoReflect().SetUnknown(unknown) },
		"source":   func(p *enrollmentv1.InstallationPlan) { p.Source.ProtoReflect().SetUnknown(unknown) },
		"nothing":  func(*enrollmentv1.InstallationPlan) {},
	} {
		plan := &enrollmentv1.InstallationPlan{StrengthenedChain: true,
			Regional: &enrollmentv1.RegionalSettings{Language: "fr", TimeZone: "Europe/Paris", Keyboard: "fr"},
			Hardware: &enrollmentv1.ExpectedHardware{Manufacturer: "Exemple", Model: "Portable 1"},
			Source:   &enrollmentv1.SystemSource{Url: "https://miroir.example.org/atoll", AuthorityDer: authoritytest.Root(t, time.Now(), nil)}}
		add(plan)
		payload, err := encoding.Marshal(&enrollmentv1.Organization{Authorities: named(ca), Plan: plan, SignedUnix: now.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := encoding.Marshal(&enrollmentv1.OrganizationFile{Payload: payload,
			Signature: ed25519.Sign(signer.Key, message(payload)), Certificate: signer.Certificate})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Accept(raw, now); (err == nil) != (name == "nothing") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
