package enrollment

import (
	"crypto/sha256"
	"strings"
	"testing"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

const testActivationCode = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01"

func testPerson(t *testing.T, id string, secrets bool) *enrollmentv1.EnrolledPerson {
	t.Helper()
	print, ok := ActivationPrint(testActivationCode)
	if !ok {
		t.Fatal("activation code not read")
	}
	p := &enrollmentv1.EnrolledPerson{Id: id, Name: "Lucie", ActivationCode: print[:]}
	if secrets {
		s, err := SealSecrets(id, testActivationCode, map[string][]byte{"given-catalog-tokens.json": []byte(`{"https://catalog.example.org/":"jeton"}`)}, []string{"given-catalog:x"})
		if err != nil {
			t.Fatal(err)
		}
		p.Secrets = s
	}
	return p
}

// The people of a configuration are read with it, strictly: each with her
// policy, once, named, the print of her code and her secrets well formed.
func TestConfigurationPeople(t *testing.T) {
	key := orgcatest.New()
	public := key.Authorities()
	docs := testDocuments(t, key, "poste-01")
	raw, err := NewConfiguration("poste-01", docs, public, testNow, testPerson(t, "p1", true))
	if err != nil {
		t.Fatal(err)
	}
	c, err := ReadConfiguration(raw, public, testAt)
	if err != nil || len(c.People) != 1 || c.People[0].ID != "p1" || c.People[0].Name != "Lucie" || c.People[0].Secrets == nil {
		t.Fatalf("people not read: %v", err)
	}
	if want := sha256.Sum256([]byte("ABCDEFGHJKMNPQRSTVWXYZ01")); c.People[0].Activation != want {
		t.Fatal("print of the activation code not that of the code as read")
	}
	if strings.Contains(string(raw), "catalog.example.org") || strings.Contains(string(raw), "jeton") {
		t.Fatal("secrets in clear in the configuration")
	}

	person := func(change func(*enrollmentv1.EnrolledPerson)) *enrollmentv1.EnrolledPerson {
		p := testPerson(t, "p1", true)
		change(p)
		return p
	}
	many := make([]*enrollmentv1.EnrolledPerson, MaxPeople+1)
	for i := range many {
		many[i] = testPerson(t, "p1", false)
	}
	for name, people := range map[string][]*enrollmentv1.EnrolledPerson{
		"twice":              {testPerson(t, "p1", false), testPerson(t, "p1", false)},
		"without policy":     {testPerson(t, "p2", false)},
		"invalid identifier": {person(func(p *enrollmentv1.EnrolledPerson) { p.Id = "P1" })},
		"without name":       {person(func(p *enrollmentv1.EnrolledPerson) { p.Name = "" })},
		"name not trimmed":   {person(func(p *enrollmentv1.EnrolledPerson) { p.Name = " Lucie" })},
		"name too long":      {person(func(p *enrollmentv1.EnrolledPerson) { p.Name = strings.Repeat("é", 65) })},
		"control in name":    {person(func(p *enrollmentv1.EnrolledPerson) { p.Name = "Lu\ncie" })},
		"short print":        {person(func(p *enrollmentv1.EnrolledPerson) { p.ActivationCode = p.ActivationCode[:31] })},
		"short wrapped":      {person(func(p *enrollmentv1.EnrolledPerson) { p.Secrets.Wrapped = p.Secrets.Wrapped[:39] })},
		"short nonce":        {person(func(p *enrollmentv1.EnrolledPerson) { p.Secrets.Nonce = p.Secrets.Nonce[:11] })},
		"unreadable secrets": {person(func(p *enrollmentv1.EnrolledPerson) { p.Secrets.Manifest = []byte("not a manifest") })},
		"secrets in clear": {person(func(p *enrollmentv1.EnrolledPerson) {
			p.Secrets.Manifest = []byte(`{"format":3,"protection":"none","content":{}}`)
		})},
		"costly derivation": {person(func(p *enrollmentv1.EnrolledPerson) {
			p.Secrets.Manifest = []byte(strings.Replace(string(p.Secrets.Manifest), `"memory":65536`, `"memory":1048576`, 1))
		})},
		"unknown field": {person(func(p *enrollmentv1.EnrolledPerson) {
			p.Secrets.Manifest = []byte(strings.Replace(string(p.Secrets.Manifest), `{"format"`, `{"other":1,"format"`, 1))
		})},
		"too many": many,
	} {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: docs, People: people})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReadConfiguration(raw, public, testAt); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := NewConfiguration("poste-01", docs, public, testNow, people...); err == nil {
			t.Errorf("%s: made", name)
		}
	}
}

func TestSealSecretsRefusals(t *testing.T) {
	state := map[string][]byte{"network-state.pb": {}}
	for name, s := range map[string]struct {
		id, code string
		state    map[string][]byte
	}{
		"invalid identifier": {"P1", testActivationCode, state},
		"invalid code":       {"p1", "ABCD", state},
		"nothing to seal":    {"p1", testActivationCode, nil},
	} {
		if _, err := SealSecrets(s.id, s.code, s.state, nil); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	if _, ok := ActivationPrint("abcd efgh jkmn pqrs tvwx yzol"); !ok {
		t.Error("code read without its tolerance")
	}
}

// One bound for the identifier of a person, that of her policy
// (policy.MaxPersonID): at the enrollment, for an addition and for what the
// MDM seals.
func TestPersonIDBound(t *testing.T) {
	for n, want := range map[int]bool{policy.MaxPersonID: true, policy.MaxPersonID + 1: false} {
		id := strings.Repeat("a", n)
		p := testPerson(t, "p1", false)
		p.Id = id
		if _, err := readPeople(&enrollmentv1.InitialConfiguration{People: []*enrollmentv1.EnrolledPerson{p}}, map[string]bool{id: true}); (err == nil) != want {
			t.Errorf("%d characters: %v", n, err)
		}
		if _, err := SealSecrets(id, testActivationCode, map[string][]byte{"wifi.pb": {1}}, nil); (err == nil) != want {
			t.Errorf("secrets, %d characters: %v", n, err)
		}
	}
}
