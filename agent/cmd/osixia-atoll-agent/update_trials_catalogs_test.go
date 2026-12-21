package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

func updateTrialCatalog(t *testing.T) (*islets, ed25519.PrivateKey, envlist.Identity, string) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := testIslets(t, true)
	path := filepath.Join(t.TempDir(), "environments.json")
	s.trusted, err = envlist.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json"))}
	id := envlist.Identity{Person: "p1", Publisher: "osixia", PublisherKey: hex.EncodeToString(public), Islet: "internet", System: "linux", Architecture: "amd64", Version: "2"}
	return s, key, id, path
}

// A single mirror is stale for the first installation but up to date for
// the second. Its valid offer must survive rejection of the first one.
func TestUpdateTrialsMixedCatalogHistory(t *testing.T) {
	s, key, id, path := updateTrialCatalog(t)
	at := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	id.CatalogGenerated = at.Add(time.Hour).Unix()
	first, err := s.trusted.Add(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	id.CatalogGenerated = at.Add(-time.Hour).Unix()
	second, err := s.trusted.Add(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.trusted, err = envlist.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, plan, err := s.isletUpdates(&agentv1.Request{
		IsletCatalogs:     signedCatalogAt(t, key, at, "2", "3"),
		IsletUpdateOffers: []*agentv1.IsletUpdateOffer{{Environment: first.ID, Version: "3"}, {Environment: second.ID, Version: "3"}},
	})
	if err != nil || plan.GetDecision() != agentv1.IsletUpdatePlan_DECISION_ASK {
		t.Fatal(plan, err)
	}
	if s.updates.state.Mentions(first.ID) || !s.updates.state.Mentions(second.ID) {
		t.Fatal("the plan ignored per-islet catalog history")
	}
}

// A newer catalog can move a tag back. Reverting the renewed disk later
// must not allow replay of the catalog predating that change.
func TestUpdateTrialsRevertedDiskKeepsCatalogDate(t *testing.T) {
	s, key, id, path := updateTrialCatalog(t)
	at := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	e, err := s.trusted.Add(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.trusted.Opened([]string{e.ID}); err != nil {
		t.Fatal(err)
	}
	used, _ := s.entry(e.ID)
	version, generated, err := s.offered(used, signedCatalogAt(t, key, at, "2", "1"), policy.Policy{}, true)
	if err != nil || version != "1" || generated != at.Unix() {
		t.Fatal(version, generated, err)
	}
	p := isletupdate.Prepared{From: "2", Version: version, Generated: generated, Renew: true, Keep: true}
	if err = s.updates.state.Prepare(e.ID, p); err != nil {
		t.Fatal(err)
	}
	completeTestSwitch(t, s, e.ID)
	if err = s.commitIsletUpdate(e.ID, version); err != nil {
		t.Fatal(err)
	}
	if _, err = s.trusted.BeginRevert(e.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.trusted.Reverted(e.ID); err != nil {
		t.Fatal(err)
	}
	// The prior disk is still used after the return.
	list, err := envlist.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	restored := list.Entries()[0]
	if restored.Version != "2" || !restored.Used() || restored.CatalogGenerated != at.Unix() {
		t.Fatalf("restored: %+v", restored)
	}
	stale := signedCatalogAt(t, key, at.Add(-time.Minute), "2", "3")
	if _, _, err = s.offered(restored, stale, policy.Policy{}, true); !errors.Is(err, isletupdate.ErrOlderCatalog) {
		t.Fatal(err)
	}
}

// The policy's tag is resolved independently for each architecture and
// cannot fall back to another admitted key of the same publisher.
func TestUpdateTrialsPolicyTagAcrossArchitectures(t *testing.T) {
	s, key, id, _ := updateTrialCatalog(t)
	id.Instance = "bureau"
	id.Tag = "personal"
	e, err := s.trusted.Add(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := policy.Policy{Islets: map[string]policy.Islet{"bureau": {Image: "osixia/internet", Tag: "stable"}}}
	raw := signedCatalog(t, key, "2", "3", "4")[0].Catalog
	var c catalog.Catalog
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	c.Items[1].Tags = []string{"stable"}
	c.Items[2].Tags = []string{"personal"}
	arm := c.Items[1]
	arm.Architecture = "arm64"
	arm.Version = "5"
	c.Items = append(c.Items, arm)
	raw, err = json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	signed := []*agentv1.SignedCatalog{{Catalog: raw, Signature: catalog.Sign(raw, key)}}
	if v, _, err := s.offered(e, signed, rules, false); err != nil || v != "3" {
		t.Fatal(v, err)
	}
	if v, _, err := s.offered(e, signed, policy.Policy{}, false); err != nil || v != "4" {
		t.Fatal(v, err)
	}
	public, replacement, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	signed[0].Signature = catalog.Sign(raw, replacement)
	if _, _, err = s.offered(e, signed, rules, false); !errors.Is(err, isletupdate.ErrUnverified) {
		t.Fatal(err)
	}
}
