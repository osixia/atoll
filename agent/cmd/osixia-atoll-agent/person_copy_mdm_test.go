package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// installPersonMDM gives store the document of the MDM of person alone:
// the USB locked for everyone, the network « Maison » given with its
// password.
func installPersonMDM(t *testing.T, store *policystore.Store, person string) {
	t.Helper()
	anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
	data, err := json.Marshal(policy.Policy{
		USB:          &policy.Setting[policy.Permission]{Value: false},
		WiFiNetworks: map[string]policy.Setting[policy.OrgWiFi]{"maison": {Value: policy.OrgWiFi{SSID: "Maison", Security: policy.WiFiPersonal, Password: "motdepasse"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMPerson, Person: person, Revision: 1, Locks: map[string]policy.Lock{"usb": policy.LockAll}, Document: data}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// Adding a person locally is independent of import and export. Until the
// MDM sends her own document, only the shared settings apply (section 8.2).
func TestAddPersonWithoutPolicyOnManagedComputer(t *testing.T) {
	tr, store := computer(t, nil)
	first := tr.person()
	installTestMDM(t, store, first)
	anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
	raw, err := policy.SignMDM(policy.MDMDocument{
		Computer: anchor.Computer, Kind: policy.MDMOrganization, Revision: 1,
		Document: json.RawMessage(`{"name":"Osixia"}`),
	}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	call := withPersons(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{}
	}, tr.people, personsActions{iso: true, allowed: func() bool { return true }})
	r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_ADD_PERSON, PersonName: "Lucie"})
	id := r.PersonAdded
	if r.Error != "" || id == "" || id == first || !tr.people.Known(id) {
		t.Fatalf("add person: %v", r)
	}
	checkShared := func() {
		t.Helper()
		if store.Computer().ExportAllowed() || store.ComputerSetBy("export") != policy.SetByOrganization || store.Organization().Name != "Osixia" {
			t.Fatal("computer or organization settings lost")
		}
	}
	checkShared()
	if p := store.Effective(id); p.USB != nil || p.Camera != nil || len(p.Locked) != 0 {
		t.Fatal("inherited the first person's policy")
	}
	if local, from := store.MDMOrigin(id); !local || from != "" || store.MDMRevision(policy.MDMPerson, id) != 0 {
		t.Fatalf("unexpected origin before the first document: %v %q", local, from)
	}

	installPersonMDM(t, store, id)
	checkShared()
	if local, from := store.MDMOrigin(id); local || from != "" || store.MDMRevision(policy.MDMPerson, id) != 1 {
		t.Fatalf("unexpected origin after the first document: %v %q", local, from)
	}
	if p := store.Effective(id); p.USB == nil || p.USB.Value || p.Locked["usb"] != policy.LockAll || p.Camera != nil || len(p.WiFiNetworks) != 1 {
		t.Fatal("first individual document not applied")
	}
}

// A person duplicated on a computer an MDM manages holds the rules of the
// MDM of the person copied, locks included, without the MDM; the state
// given to the MDM says her local, copied from that person.
func TestDuplicatePersonCopiesMDM(t *testing.T) {
	tr, r := duplicateComputer(t)
	installPersonMDM(t, tr.store, tr.person())
	codes, _, err := tr.duplicatePerson(t.Context(), r)
	if err != nil || len(codes) != 1 {
		t.Fatalf("duplicate: %v %v", codes, err)
	}
	added := codes[0].Person
	if p := tr.store.Effective(added); p.Locked["usb"] != policy.LockAll || p.USB == nil || p.USB.Value {
		t.Fatalf("rules of the person added: %+v", p)
	}
	if got := tr.store.SetBy(added, "usb"); got != policy.SetByOrganization {
		t.Fatalf("set by %q", got)
	}
	if local, from := tr.store.MDMOrigin(added); !local || from != tr.person() {
		t.Fatalf("origin: %v %q", local, from)
	}
}

// Out of this computer, the signed document goes only with every secret
// of the policy chosen: its bytes carry them all.
func TestExportCarriesMDMWithItsSecrets(t *testing.T) {
	tr, r := duplicateComputer(t)
	installPersonMDM(t, tr.store, tr.person())
	var omitted referenceOmissions
	for _, c := range []struct {
		local   bool
		secrets []string
		carried bool
	}{
		{false, nil, false},
		{false, []string{"wifi:maison"}, true},
		{true, nil, true},
	} {
		r.Transfer.People[0].Secrets = c.secrets
		a, err := tr.archive(r.Transfer, &omitted, c.local)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.People[0].MDM != nil; got != c.carried {
			t.Fatalf("local %v, secrets %v: carried %v", c.local, c.secrets, got)
		}
	}
	r.Transfer.People[0].Policy = false
	if a, err := tr.archive(r.Transfer, &omitted, true); err != nil || a.People[0].MDM != nil {
		t.Fatalf("without her policy: %v", err)
	}
}
