package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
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
