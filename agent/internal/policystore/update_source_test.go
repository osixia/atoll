package policystore

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

// The source of the updates follows the signed documents of the MDM, given,
// replaced then removed, and is refused without its lock.
func TestUpdateSourceOfMDM(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := policy.AuthorityPEM(authoritytest.Root(t, time.Now(), nil))
	give := func(revision uint64, address string, locks map[string]policy.Lock) error {
		var c policy.Computer
		if address != "" {
			c.UpdateSource = &policy.Setting[policy.UpdateSource]{Value: policy.UpdateSource{URL: address, Authority: root}}
		}
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		// A MDM checks what it signs as the computer reads it.
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: testAnchor.Computer, Kind: policy.MDMComputer, Revision: revision, Locks: locks, Document: data}, testMDMKey)
		if err != nil {
			return err
		}
		_, err = s.InstallMDM(testAnchor, [][]byte{raw}, nil, time.Now())
		return err
	}
	all := map[string]policy.Lock{"updateSource": policy.LockAll}
	for i, address := range []string{"https://un.example.org", "https://deux.example.org/atoll"} {
		if err := give(uint64(i+1), address, all); err != nil {
			t.Fatal(err)
		}
		if got := s.ShownComputer().SystemSource().URL; got != address {
			t.Fatalf("%q, want %q", got, address)
		}
	}
	for name, err := range map[string]error{
		"free": give(3, "https://trois.example.org", nil), "for the person": give(3, "https://trois.example.org", map[string]policy.Lock{"updateSource": policy.LockPerson}),
		"in clear": give(3, "http://trois.example.org", all),
	} {
		if err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if got := s.ShownComputer().SystemSource().Host(); got != "deux.example.org" {
		t.Fatal("a refused document changed the source", got)
	}
	if err := give(3, "", nil); err != nil {
		t.Fatal(err)
	}
	if s.ShownComputer().SystemSource() != (policy.UpdateSource{}) {
		t.Fatal("the source stays once removed")
	}
}
