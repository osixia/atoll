package policystore

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// The fixed addresses of the MDM locked for everyone, or the entry of one
// forbidden so, clear those of every person, one no policy names included.
func TestOwnAddressesRecorded(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.OnEveryone(func() []string { return []string{"p1", "p2", "../p3"} })
	document := func(revision uint64, address string, allowed bool, locks map[string]policy.Lock) []byte {
		return signed(t, policy.MDMComputer, "", revision, locks, policy.Computer{LocalAddresses: &policy.Setting[bool]{Value: allowed},
			FixedAddresses: &policy.Setting[[]policy.FixedAddress]{Value: []policy.FixedAddress{{AnyCard: true, Address: address, Mask: 24}}}})
	}
	want := func(keys ...string) {
		t.Helper()
		for _, person := range []string{"p1", "p2"} {
			if got := s.OwnChoicesToClear(person); !slices.Equal(got, keys) {
				t.Fatalf("%s: %v, want %v", person, got, keys)
			}
			if err := s.OwnChoicesCleared(person, keys); err != nil {
				t.Fatal(err)
			}
		}
		if got := s.OwnChoicesToClear("../p3"); got != nil {
			t.Fatalf("no person: %v", got)
		}
	}
	all := map[string]policy.Lock{policy.FixedAddressesLock: policy.LockAll, policy.LocalAddressesLock: policy.LockAll}
	install(t, s, document(1, "192.168.1.20", true, map[string]policy.Lock{policy.FixedAddressesLock: policy.LockPerson}))
	want()
	install(t, s, document(2, "192.168.1.20", true, all))
	want(policy.FixedAddressesLock)
	install(t, s, document(3, "192.168.1.20", false, all))
	want(policy.LocalAddressesLock)
	install(t, s, document(4, "192.168.1.21", false, all))
	want(policy.FixedAddressesLock)
	if s.ShownComputer().FixedAddresses == nil || s.ShownComputer().LocalAddressesAllowed() {
		t.Fatal("not in force")
	}
	// Taken back by the MDM: nothing stays.
	install(t, s, signed(t, policy.MDMComputer, "", 5, nil, policy.Computer{}))
	want()
	if s.ShownComputer().FixedAddresses != nil || !s.ShownComputer().LocalAddressesAllowed() {
		t.Fatal("still in force")
	}
}

// A local configuration carrying fixed addresses is refused.
func TestLocalAddressesRefused(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := policy.Computer{FixedAddresses: &policy.Setting[[]policy.FixedAddress]{Value: []policy.FixedAddress{{AnyCard: true, Address: "192.168.1.20", Mask: 24}}}}
	if _, err := s.SetComputer(c); err == nil || s.ShownComputer().FixedAddresses != nil {
		t.Fatalf("local fixed addresses: %v", err)
	}
	if _, err := s.SetComputer(policy.Computer{LocalAddresses: &policy.Setting[bool]{}}); err != nil || s.ShownComputer().LocalAddressesAllowed() {
		t.Fatalf("entry forbidden by the administrator: %v", err)
	}
}
