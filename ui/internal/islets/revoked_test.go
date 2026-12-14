package islets

import (
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
)

// An installed islet whose key is revoked still works, but is no longer
// verified nor its publisher's: its publisher may give it again with a new
// key, which is not a duplicate.
func TestRevokedIslet(t *testing.T) {
	revoked := map[string]bool{"0011223344556677": true}
	s := &Store{Revoked: func(r Record) bool { return revoked[r.KeyID] }, records: []Record{
		{ID: "islet-9", Name: "Perso", Verified: true, Publisher: "osixia", PublisherIslet: "perso", KeyID: "0011223344556677"},
		{ID: "islet-10", Name: "Travail", Verified: true, Publisher: "osixia", PublisherIslet: "travail", KeyID: "8899aabbccddeeff"},
		{ID: "islet-11", Name: "Ancien", Verified: true, Publisher: "osixia", PublisherIslet: "ancien"},
	}}
	list := s.List()
	if list[0].Verified || list[0].Publisher != "" || list[0].PublisherIslet != "" {
		t.Fatalf("revoked islet still verified: %+v", list[0])
	}
	if !list[1].Verified || list[1].Publisher != "osixia" || !list[2].Verified {
		t.Fatalf("other islets changed: %+v", list[1:])
	}
	if !s.records[0].Verified {
		t.Fatal("record changed: the key may be trusted again by a later policy")
	}
	file := func(islet string) *isletfile.File {
		return &isletfile.File{Verified: true, Manifest: isletfile.Manifest{Publisher: &isletfile.Publisher{ID: "osixia", Islet: islet}}}
	}
	if s.duplicate(file("perso")) || !s.duplicate(file("travail")) {
		t.Fatal("duplicate ignores the revocation")
	}
}
