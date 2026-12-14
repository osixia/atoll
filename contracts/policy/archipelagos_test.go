package policy

import "testing"

// An archipelago of the policy holds its islets, in their order, fixed:
// they are there whatever the person chose, and she puts none other in it.
func TestArchipelagoOf(t *testing.T) {
	p, err := Parse([]byte(`{"archipelagos":{"travail":{"name":"Travail","cohabitation":"none","islets":[{"key":"travail","image":"osixia/debian"},{"key":"debian"}]},
		"jeux":{"name":"Jeux","cohabitation":"stop","islets":[]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.ArchipelagoOf(Named{Key: "travail", Image: "osixia/debian"}, "4") != "travail" || p.ArchipelagoOf(Named{Key: "debian"}, "1") != "travail" {
		t.Fatal("placed by the policy")
	}
	if p.ArchipelagoOf(Named{Key: "travail", Image: "osixia/autre"}, "4") != "4" || p.ArchipelagoOf(Named{}, "jeux") != "1" || p.ArchipelagoOf(Named{}, "0") != "1" || p.ArchipelagoOf(Named{}, "1000") != "1000" {
		t.Fatal("put by the person, never into one of the policy")
	}
	if !p.ArchipelagoImposed(Named{Key: "debian"}) || p.ArchipelagoImposed(Named{Key: "web", Image: "osixia/web"}) {
		t.Fatal("imposed")
	}
	if p.CohabitationOf("travail", CohabitationStandby) != CohabitationNone || p.CohabitationOf("3", CohabitationNone) != CohabitationNone {
		t.Fatal("cohabitation")
	}
	for _, bad := range []string{`{"archipelagos":{"2":{"name":"X","cohabitation":"none","islets":[]}}}`, `{"archipelagos":{"travail":{"name":"","cohabitation":"none","islets":[]}}}`,
		`{"archipelagos":{"travail":{"name":"T","cohabitation":"pause","islets":[]}}}`,
		`{"archipelagos":{"a":{"name":"A","cohabitation":"none","islets":[{"key":"debian"}]},"b":{"name":"B","cohabitation":"none","islets":[{"key":"debian"}]}}}`,
		`{"islets":{"web":{"image":"osixia/web","archipelago":{"value":"jeux"}}}}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if p.NewArchipelagoKey("Travail") != "travail-2" || p.NewArchipelagoKey("2024 Projets") != "archipel-2024-projets" {
		t.Fatalf("keys: %s %s", p.NewArchipelagoKey("Travail"), p.NewArchipelagoKey("2024 Projets"))
	}
	if !ValidArchipelago("1") || !ValidArchipelago("travail") || ValidArchipelago("0") || ValidArchipelago("-a") || !PersonArchipelago("12") || PersonArchipelago("travail") {
		t.Fatal("identifiers")
	}
}

// The islet by default: in the person's policy, named as the others.
func TestDefaultIslet(t *testing.T) {
	p, err := Parse([]byte(`{"defaultIslet":{"value":{"key":"travail","image":"osixia/debian"},"imposed":true}}`))
	if err != nil || p.DefaultIslet == nil || !p.DefaultIslet.Imposed || p.DefaultIslet.Value.Named() != (Named{Key: "travail", Image: "osixia/debian"}) {
		t.Fatalf("read: %+v %v", p.DefaultIslet, err)
	}
	if _, err := Parse([]byte(`{"defaultIslet":{"value":{"key":""}}}`)); err == nil {
		t.Fatal("an islet without name accepted")
	}
}
