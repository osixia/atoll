package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// signedCatalog is the catalog of osixia, its internet at the versions
// given, the last its latest.
func signedCatalog(t *testing.T, key ed25519.PrivateKey, versions ...string) []*agentv1.SignedCatalog {
	t.Helper()
	sum := strings.Repeat("a", 64)
	c := catalog.Catalog{Format: catalog.Format, Publisher: "osixia", Name: "Osixia", Generated: time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)}
	for _, v := range versions {
		c.Items = append(c.Items, catalog.Item{ID: "internet", Islet: "internet", Name: "Internet", Version: v, System: "linux", Architecture: "amd64", Size: 1, SHA256: sum,
			Parts: []catalog.Part{{Size: 1, SHA256: sum, URLs: []string{"internet-" + v + ".atoll"}}}})
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return []*agentv1.SignedCatalog{{Catalog: raw, Signature: catalog.Sign(raw, key)}}
}

// An islet of a publisher, never run, is offered to its catalogs; the
// version its tag names in the catalog signed is downloaded automatically;
// verified here, its disk read from a file of the session, the islet takes
// it and stays in its state of base. Never while it runs, never another
// version, never once it ran.
func TestIsletUpdates(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json")), session: os.Getuid(),
		now: func() time.Time { return time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC) }}
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "")
	if err != nil {
		t.Fatal(err)
	}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES})
	if r.Error != "" || len(r.IsletUpdateCandidates) != 1 || r.IsletUpdateCandidates[0].Environment != id || r.IsletUpdateCandidates[0].Version != "1" {
		t.Fatalf("candidates %v, %s", r.IsletUpdateCandidates, r.Error)
	}
	catalogs := signedCatalog(t, private, "1", "2")
	offer := []*agentv1.IsletUpdateOffer{{Environment: id, Version: "2", Size: 8}}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: offer}); r.Error == "" {
		t.Fatal("an offer without its catalog")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: offer, IsletCatalogs: catalogs}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_ASK {
		t.Fatalf("plan %v, %s", r.IsletUpdatePlan, r.Error)
	}
	for _, bad := range []*agentv1.IsletUpdateOffer{{Environment: id, Version: "1"}, {Environment: "debian", Version: "2"}, {Environment: id, Version: "x"}} {
		if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: []*agentv1.IsletUpdateOffer{bad}, IsletCatalogs: catalogs}); r.Error == "" {
			t.Errorf("offer %v accepted", bad)
		}
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DEFER_ISLET_UPDATES}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_DEFERRED {
		t.Fatalf("deferred: %v, %s", r.IsletUpdatePlan, r.Error)
	}
	// The new version, downloaded by the session.
	data := []byte("new disk")
	sum := sha256.Sum256(data)
	disk := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(disk, data, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(strings.Replace(strings.Replace(string(testManifest), `"version":"1"`, `"version":"2"`, 1),
		`"disk":{"size":1,`, `"disk":{"size":`+strconv.Itoa(len(data))+`,`, 1))
	manifest = []byte(strings.Replace(string(manifest), strings.Repeat("0", 64), hex.EncodeToString(sum[:]), 1))
	update := &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: id, IsletManifest: manifest, IsletSignature: isletfile.Sign(manifest, private), IsletDiskPath: disk, IsletCatalogs: catalogs}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: id, IsletManifest: manifest, IsletSignature: isletfile.Sign(manifest, private), IsletDiskPath: disk, IsletCatalogs: signedCatalog(t, private, "2", "1")}); r.Error == "" {
		t.Fatal("a version the catalog does not name taken")
	}
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING, Running: []string{"debian"}})
	s.updates.setRunning([]string{id})
	if r := call(ctx, update); r.Error == "" {
		t.Fatal("replaced while it runs")
	}
	s.updates.setRunning(nil)
	if r := call(ctx, update); r.Error != "" {
		t.Fatal(r.Error)
	}
	if e, _ := s.entry(id); e.Version != "1" {
		t.Fatalf("prepared update already installed: %+v", e)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_COMMIT_ISLET_UPDATE, Environment: id, IsletUpdateVersion: "2"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if e, _ := s.entry(id); e.Version != "2" || !e.InBaseState() {
		t.Fatalf("after: %+v", e)
	}
	if r := call(ctx, update); r.Error == "" {
		t.Fatal("the same version taken again")
	}
	// Another islet of the same image: its disk, read once, is not read
	// again; one never read is refused.
	second, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "")
	if err != nil {
		t.Fatal(err)
	}
	again := &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: second, IsletManifest: manifest, IsletSignature: isletfile.Sign(manifest, private), IsletCatalogs: catalogs}
	if r := call(ctx, again); r.Error != "" {
		t.Fatalf("the image read once: %s", r.Error)
	}
	if err := s.commitIsletUpdate(second, "2"); err != nil {
		t.Fatal(err)
	}
	other := []byte(strings.Replace(string(manifest), `"version":"2"`, `"version":"3"`, 1))
	other = []byte(strings.Replace(string(other), hex.EncodeToString(sum[:]), strings.Repeat("1", 64), 1))
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: second, IsletManifest: other, IsletSignature: isletfile.Sign(other, private), IsletCatalogs: signedCatalog(t, private, "1", "2", "3")}); r.Error == "" {
		t.Fatal("a disk never read taken")
	}
	// Once it ran, it holds the person's: shown as used, never replaced by
	// the plan, an offer for it refused.
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING, Running: []string{id}})
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING})
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES})
	if len(r.IsletUpdateCandidates) != 2 || r.IsletUpdateCandidates[0].Environment != id || !r.IsletUpdateCandidates[0].Used ||
		r.IsletUpdateCandidates[1].Environment != second || r.IsletUpdateCandidates[1].Used {
		t.Fatalf("a used islet offered: %v", r.IsletUpdateCandidates)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: []*agentv1.IsletUpdateOffer{{Environment: id, Version: "3"}},
		IsletCatalogs: signedCatalog(t, private, "1", "2", "3")}); r.Error == "" {
		t.Fatal("an offer for a used islet taken")
	}
}

// An islet whose network is cut runs without being in running, which names
// those whose tunnels are kept: started tells it, and it leaves its state
// of base all the same, never to be replaced.
func TestStartedWithoutNetwork(t *testing.T) {
	s, _, _ := testIslets(t, true)
	public, private, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json")), session: os.Getuid()}
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "")
	if err != nil {
		t.Fatal(err)
	}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING, Started: []string{id}})
	if !s.updates.isRunning(id) {
		t.Fatal("an islet without network taken as stopped")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES}); len(r.IsletUpdateCandidates) != 1 || !r.IsletUpdateCandidates[0].Used {
		t.Fatalf("an islet that ran without network offered: %v", r.IsletUpdateCandidates)
	}
}
