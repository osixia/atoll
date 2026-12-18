package islets

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
)

func TestRevokedFileRefusedEvenWhenUnverifiedAllowed(t *testing.T) {
	s, machines, sign := signedStore(t)
	key := hex.EncodeToString(s.keys()[0].Public)
	s.Keys = nil
	data := file(t, version("1", testDisk), testDisk, sign)
	if _, verified, err := s.Preview(bytes.NewReader(data)); err != nil || verified {
		t.Fatalf("unknown signature: verified %v, error %v", verified, err)
	}
	s.RevokedKeys = func() []string { return []string{key} }
	for _, as := range []As{{}, {ParentOnly: true}} {
		if _, err := s.ImportAs(t.Context(), bytes.NewReader(data), nil, as, nothing); !errors.Is(err, isletfile.ErrRevoked) {
			t.Fatalf("revoked file after preview: %v", err)
		}
	}
	if _, _, err := s.Preview(bytes.NewReader(data)); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("revoked preview: %v", err)
	}
	if len(machines.defined) != 0 || s.hasImage(testManifest().Disk.SHA256) {
		t.Fatal("revoked file was installed")
	}
	if _, verified, err := s.Preview(bytes.NewReader(file(t, testManifest(), testDisk, nil))); err != nil || verified {
		t.Fatalf("unsigned file: verified %v, error %v", verified, err)
	}
}

func TestRevokedAncestorOfKeptImage(t *testing.T) {
	s, machines, sign := signedStore(t)
	s.inspectLayer = func(context.Context, string, int64, string) error { return nil }
	base := version("1", testDisk)
	middle := layerOver(base, "Bureau", []byte("middle"))
	top := layerOver(middle, "Travail", []byte("top"))
	data := file(t, top, []byte("top"), nil)
	for _, parent := range [][]byte{file(t, base, testDisk, sign), file(t, middle, []byte("middle"), nil)} {
		if _, err := s.ImportAs(t.Context(), bytes.NewReader(parent), nil, As{ParentOnly: true}, nothing); !errors.Is(err, ErrParentKept) {
			t.Fatal(err)
		}
	}
	r, err := s.Import(t.Context(), bytes.NewReader(data), nothing)
	if err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(s.keys()[0].Public)
	s.RevokedKeys = func() []string { return []string{key} }
	s.Keys = nil
	if _, _, err := s.Preview(bytes.NewReader(data)); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("layer preview: %v", err)
	}
	if _, err := s.Import(t.Context(), bytes.NewReader(data), nothing); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("new layer: %v", err)
	}
	if _, err := s.NewInstance(t.Context(), r.ID); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("new instance: %v", err)
	}
	if _, err := s.InstanceOfHash(t.Context(), base.Disk.SHA256, "", "", As{}); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("kept image: %v", err)
	}
	if len(machines.defined) != 1 || len(s.List()) != 1 || s.List()[0].ID != r.ID {
		t.Fatal("existing islet changed")
	}
}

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
