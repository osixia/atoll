package main

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The tag the person chose is kept for an islet of a publisher, a tag of a
// catalog only; that of the policy goes first (ARCHITECTURE.md 12.9,
// « Étiquettes »).
func TestIsletFollowsChosenTag(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	signature := isletfile.Sign(testManifest, key)
	if _, err := s.addFollowing(ctx, testManifest, signature, "", "../13"); err == nil {
		t.Fatal("a tag out of a catalog kept")
	}
	id, err := s.addFollowing(ctx, testManifest, signature, "", "13")
	if err != nil {
		t.Fatal(err)
	}
	e, _ := s.entry(id)
	if e.Tag != "13" || followedTag(policy.Policy{}, e) != "13" {
		t.Fatalf("tag %q", e.Tag)
	}
	latest, err := s.addFollowing(ctx, testManifest, signature, "", "latest")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(latest); e.Tag != "" || followedTag(policy.Policy{}, e) != "latest" {
		t.Fatalf("latest kept as %q", e.Tag)
	}
	// One more of it follows its tag; not that of an unknown islet.
	another, err := s.addLike(ctx, testManifest, signature, "", "", id)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(another); e.Tag != "13" {
		t.Fatalf("another islet follows %q", e.Tag)
	}
	unknown, err := s.addLike(ctx, testManifest, signature, "", "", "x")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(unknown); e.Tag != "" {
		t.Fatalf("islet of an unknown one follows %q", e.Tag)
	}
	// Nor that of an islet of another person, whose tag it would tell.
	s.person = func() string { return "p2" }
	other, err := s.addLike(ctx, testManifest, signature, "", "", id)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(other); e.Tag != "" {
		t.Fatalf("islet of another person follows %q", e.Tag)
	}
	s.person = func() string { return "p1" }
	// An islet of the policy follows its tag, whatever the person chose.
	e.Instance = "travail"
	p := policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: e.Publisher + "/" + e.PublisherIslet, Tag: "stable"}}}
	if got := followedTag(p, e); got != "stable" {
		t.Fatalf("policy tag %q", got)
	}
	// Made again from an export, it follows the tag the person had chosen,
	// which the policy keeps with its image.
	s.applied = func() policy.Policy {
		return policy.Policy{Islets: map[string]policy.Islet{"bureau": {Image: "osixia/internet", InitialImage: strings.Repeat("0", 64), InitialTag: "13"}}}
	}
	restored, err := s.addFollowing(ctx, testManifest, signature, "bureau", "")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(restored); e.Tag != "13" {
		t.Fatalf("restored islet follows %q", e.Tag)
	}
	s.applied = nil
	// Unsigned: no publisher, no tag.
	unsigned, err := s.addFollowing(ctx, testManifest, nil, "", "13")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(unsigned); e.Tag != "" {
		t.Fatalf("unsigned islet follows %q", e.Tag)
	}
}
