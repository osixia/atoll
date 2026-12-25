package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// signedCatalog is the catalog of osixia, its internet at the versions
// given, the last its latest.
func signedCatalog(t *testing.T, key ed25519.PrivateKey, versions ...string) []*agentv1.SignedCatalog {
	t.Helper()
	return signedCatalogAt(t, key, time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC), versions...)
}

// signedCatalogAt is signedCatalog generated at generated.
func signedCatalogAt(t *testing.T, key ed25519.PrivateKey, generated time.Time, versions ...string) []*agentv1.SignedCatalog {
	t.Helper()
	sum := strings.Repeat("a", 64)
	c := catalog.Catalog{Format: catalog.Format, Publisher: "osixia", Name: "Osixia", Generated: generated}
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
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: offer}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
		t.Fatalf("an offer without its catalog: %v, %s", r.IsletUpdatePlan, r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: offer, IsletCatalogs: catalogs}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_ASK {
		t.Fatalf("plan %v, %s", r.IsletUpdatePlan, r.Error)
	}
	// An offer that does not hold is left out alone, what was seen of its
	// islet kept as it was: the others still count.
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: []*agentv1.IsletUpdateOffer{{Environment: id, Version: "1"}}, IsletCatalogs: catalogs}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_ASK {
		t.Errorf("an offer left out changed the plan: %v, %s", r.IsletUpdatePlan, r.Error)
	}
	for _, bad := range []*agentv1.IsletUpdateOffer{{Environment: id, Version: "1"}, {Environment: "debian", Version: "2"}, {Environment: id, Version: "x"}, {Environment: id, Version: "2", Size: -1}} {
		mixed := []*agentv1.IsletUpdateOffer{bad, offer[0]}
		if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: mixed, IsletCatalogs: catalogs}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_ASK {
			t.Errorf("offer %v kept the valid one out: %v, %s", bad, r.IsletUpdatePlan, r.Error)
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
	manifest := []byte(strings.Replace(strings.Replace(string(resetManifest), `"version":"1"`, `"version":"2"`, 1),
		`"disk":{"size":1,`, `"disk":{"size":`+strconv.Itoa(len(data))+`,`, 1))
	manifest = []byte(strings.Replace(string(manifest), strings.Repeat("0", 64), hex.EncodeToString(sum[:]), 1))
	manifest = []byte(strings.Replace(string(manifest), `"backups":true`, `"backups":true,"noRemoval":true`, 1))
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
	if e, _ := s.entry(id); e.Version != "1" || e.Backups {
		t.Fatalf("prepared update already installed: %+v", e)
	}
	if err := s.commitIsletUpdate(id, "2"); err == nil {
		t.Fatal("interface committed before worker completion")
	}
	completeTestSwitch(t, s, id)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_COMMIT_ISLET_UPDATE, Environment: id, IsletUpdateVersion: "2"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if e, _ := s.entry(id); e.Version != "2" || !e.Backups || !e.NoRemoval || e.NoReset || !e.InBaseState() || e.CatalogGenerated != time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC).Unix() {
		t.Fatalf("after: %+v", e)
	}
	// Its new version forbids its removal: refused, unless the policy
	// already lifted it for this islet, whose name stays (ARCHITECTURE.md 11.2).
	updated, _ := s.entry(id)
	updated.DomainUUID = testDomainUUID
	applied := s.applied
	if err := s.removalRefusal(updated); err == nil || err.Error() != removalByFile {
		t.Fatalf("removal after the update: %v", err)
	}
	s.applied = func() policy.Policy {
		return policy.Policy{Islets: map[string]policy.Islet{updated.Instance: {Image: updated.Publisher + "/" + updated.PublisherIslet, Removals: permission(true, true)}}}
	}
	if err := s.removalRefusal(updated); err != nil {
		t.Fatalf("lift lost with the update: %v", err)
	}
	s.applied = applied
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
	completeTestSwitch(t, s, second)
	if err := s.commitIsletUpdate(second, "2"); err != nil {
		t.Fatal(err)
	}
	// A catalog older than the one that gave it its version, still signed,
	// offers it nothing, not even a version it never had; a newer one does
	// (ARCHITECTURE.md 12.9).
	e, _ := s.entry(second)
	older := signedCatalogAt(t, private, time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC), "2", "3", "1")
	if _, _, err := s.offered(e, older, policy.Policy{}, false); !errors.Is(err, isletupdate.ErrOlderCatalog) {
		t.Fatalf("an older catalog: %v", err)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: []*agentv1.IsletUpdateOffer{{Environment: second, Version: "1"}}, IsletCatalogs: older}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
		t.Fatalf("an offer from an older catalog taken: %v, %s", r.IsletUpdatePlan, r.Error)
	}
	if v, at, err := s.offered(e, signedCatalogAt(t, private, time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC), "2", "3"), policy.Policy{}, false); err != nil || v != "3" || at != time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC).Unix() {
		t.Fatalf("a newer catalog: %q %d %v", v, at, err)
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
		IsletCatalogs: signedCatalog(t, private, "1", "2", "3")}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
		t.Fatalf("an offer for a used islet taken: %v, %s", r.IsletUpdatePlan, r.Error)
	}
}

// An islet added from a signed catalog keeps its date from the addition:
// an older catalog, still signed, offers it nothing, before any update
// (ARCHITECTURE.md 12.9). Added from a file alone, it has none.
func TestCatalogDateKeptFromAddition(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json")), session: os.Getuid(),
		now: func() time.Time { return time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC) }}
	at := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	signed := signedCatalogAt(t, private, at, "1")
	c, err := catalog.Parse(signed[0].Catalog, signed[0].Signature, s.keys())
	if err != nil {
		t.Fatal(err)
	}
	c.Items[0].Disk = strings.Repeat("0", 64)
	raw, _ := json.Marshal(c)
	evidence := &agentv1.SignedCatalog{Catalog: raw, Signature: catalog.Sign(raw, private)}
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "", evidence)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := s.entry(id)
	if e.CatalogGenerated != at.Unix() {
		t.Fatalf("date at the addition: %d", e.CatalogGenerated)
	}
	older := signedCatalogAt(t, private, at.Add(-24*time.Hour), "1", "2")
	if _, _, err := s.offered(e, older, policy.Policy{}, false); !errors.Is(err, isletupdate.ErrOlderCatalog) {
		t.Fatalf("an older catalog: %v", err)
	}
	if v, _, err := s.offered(e, signedCatalogAt(t, private, at, "1", "2"), policy.Policy{}, false); err != nil || v != "2" {
		t.Fatalf("a catalog of the same date: %q, %v", v, err)
	}
	plain, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(plain); e.CatalogGenerated != 0 {
		t.Fatalf("a date without a catalog: %d", e.CatalogGenerated)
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

// Exercise the real agent authorization, including its second verification and
// durable commit. Store-only tests replace this boundary with an always-allow
// callback and cannot detect a renewal rejected as an ordinary base update.
func TestUsedIsletRenewal(t *testing.T) {
	for _, name := range []string{"keep", "discard", "ordinary", "running", "running untold", "unsigned", "other islet", "other architecture", "other tag", "wrong disk", "revoked", "revoked during verification", "backup imposed", "backup forbidden", "reset forbidden", "resets forbidden", "reset forbidden during verification"} {
		t.Run(name, func(t *testing.T) {
			public, private, _ := ed25519.GenerateKey(nil)
			s, _, _ := testIslets(t, true)
			s.applied = func() policy.Policy {
				return policy.Policy{Islets: map[string]policy.Islet{"bureau": {Image: "osixia/internet"}}}
			}
			keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
			s.keys = func() []isletfile.Key { return keys }
			statePath := filepath.Join(t.TempDir(), "updates.json")
			s.updates = &isletUpdates{state: isletupdate.OpenState(statePath), session: os.Getuid()}
			ctx := context.Background()
			id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "bureau")
			if err != nil {
				t.Fatal(err)
			}
			if err = s.trusted.Opened([]string{id}); err != nil {
				t.Fatal(err)
			}
			before, _ := s.entry(id)
			if !before.Used() {
				t.Fatal("not a used islet")
			}
			body := []byte("new disk")
			sum := sha256.Sum256(body)
			disk := filepath.Join(t.TempDir(), "disk.qcow2")
			if err = os.WriteFile(disk, body, 0600); err != nil {
				t.Fatal(err)
			}
			raw := strings.Replace(string(testManifest), `"version":"1"`, `"version":"2"`, 1)
			raw = strings.Replace(raw, `"disk":{"size":1,`, `"disk":{"size":8,`, 1)
			raw = strings.Replace(raw, strings.Repeat("0", 64), hex.EncodeToString(sum[:]), 1)
			if name == "other islet" {
				raw = strings.Replace(raw, `"islet":"internet"`, `"islet":"debian"`, 1)
			}
			if name == "other architecture" {
				raw = strings.Replace(raw, `"architecture":"amd64"`, `"architecture":"arm64"`, 1)
			}
			manifest := []byte(raw)
			request := &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: id, IsletRenew: true, IsletRenewKeep: name != "discard", IsletManifest: manifest, IsletSignature: isletfile.Sign(manifest, private), IsletDiskPath: disk, IsletCatalogs: signedCatalog(t, private, "1", "2")}
			switch name {
			case "ordinary":
				request.IsletRenew = false
			case "running":
				s.updates.setRunning([]string{id})
			case "running untold":
				// The interface says nothing of it, libvirt does.
				d := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", owner: before.Person}
				s.managed = &managedIslets{domains: map[string]*managedIslet{id: d}}
				dir := t.TempDir()
				script := "#!/bin/bash\ncase \"$4\" in\ndomname) echo " + agentipc.EnvironmentDomain(id) + " ;;\ndomstats) echo state.state=1 ;;\nesac\n"
				if err = os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			case "unsigned":
				request.IsletSignature = nil
			case "other tag":
				request.IsletCatalogs = signedCatalog(t, private, "2", "1")
			case "wrong disk":
				if err = os.WriteFile(disk, []byte("bad disk"), 0600); err != nil {
					t.Fatal(err)
				}
			case "revoked":
				keys = nil
			case "revoked during verification":
				reads := 0
				s.keys = func() []isletfile.Key {
					reads++
					if reads >= 3 {
						return nil
					}
					return keys
				}
			}
			wantKeep := request.IsletRenewKeep
			if name == "backup imposed" || name == "backup forbidden" {
				wantKeep = name == "backup imposed"
				request.IsletRenewKeep = !wantKeep
				s.applied = func() policy.Policy {
					return policy.Policy{Islets: map[string]policy.Islet{"bureau": {
						Image: "osixia/internet", RenewBackup: &policy.Setting[bool]{Value: wantKeep, Imposed: true},
					}}}
				}
			}
			forbidden := &policy.Setting[policy.Permission]{Value: false, Imposed: true}
			switch name {
			case "reset forbidden":
				s.applied = func() policy.Policy {
					return policy.Policy{Islets: map[string]policy.Islet{"bureau": {Image: "osixia/internet", Resets: forbidden}}}
				}
			case "resets forbidden":
				s.applied = func() policy.Policy {
					return policy.Policy{IsletResets: forbidden, Islets: map[string]policy.Islet{"bureau": {Image: "osixia/internet"}}}
				}
			case "reset forbidden during verification":
				late := false
				s.keys = func() []isletfile.Key { late = true; return keys }
				s.applied = func() policy.Policy {
					i := policy.Islet{Image: "osixia/internet"}
					if late {
						i.Resets = forbidden
					}
					return policy.Policy{Islets: map[string]policy.Islet{"bureau": i}}
				}
			}
			call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
			response := call(ctx, request)
			success := name == "keep" || name == "discard" || name == "backup imposed" || name == "backup forbidden"
			if !success {
				if response.Error == "" {
					t.Fatal("invalid renewal accepted")
				}
				if _, ok := s.updates.state.Prepared(id); ok {
					t.Fatal("invalid renewal persisted")
				}
				if after, _ := s.entry(id); after != before {
					t.Fatal("refused renewal changed identity")
				}
				return
			}
			if response.Error != "" {
				t.Fatal(response.Error)
			}
			prepared, ok := s.updates.state.Prepared(id)
			if !ok || !prepared.Renew || prepared.Keep != wantKeep || prepared.Image != hex.EncodeToString(sum[:]) {
				t.Fatalf("prepared: %+v", prepared)
			}
			if after, _ := s.entry(id); after != before {
				t.Fatal("authorization already changed the used islet")
			}
			// A service restart must retain both the renewal mode and backup choice.
			s.updates.state = isletupdate.OpenState(statePath)
			reopened, ok := s.updates.state.Prepared(id)
			if !ok || reopened != prepared {
				t.Fatalf("authorization lost on restart: %+v", reopened)
			}
			completeTestSwitch(t, s, id)
			commit := &agentv1.Request{Action: agentv1.Action_ACTION_COMMIT_ISLET_UPDATE, Environment: id, IsletUpdateVersion: "2"}
			if response = call(ctx, commit); response.Error != "" {
				t.Fatal(response.Error)
			}
			after, _ := s.entry(id)
			if after.Version != "2" || !after.InBaseState() {
				t.Fatalf("renewal not committed: %+v", after)
			}
			if wantKeep {
				if after.Previous == nil || after.Previous.Version != before.Version || after.Previous.Image != before.Image {
					t.Fatalf("previous version not kept: %+v", after.Previous)
				}
			} else if after.Previous != nil {
				t.Fatal("previous version kept against choice")
			}
			if response = call(ctx, commit); response.Error != "" {
				t.Fatalf("lost acknowledgement cannot be retried: %s", response.Error)
			}
		})
	}
}

// Even when it is the only offer, an imposed renewal must enter the common
// notice and deferral plan. A manual renewal cannot become an automatic offer.
func TestUsedIsletRenewalPlan(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.applied = func() policy.Policy {
		return policy.Policy{Islets: map[string]policy.Islet{"bureau": {Image: "osixia/internet"}}}
	}
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json")), session: os.Getuid(), now: func() time.Time { return now }}
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "bureau")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.trusted.Opened([]string{id}); err != nil {
		t.Fatal(err)
	}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	offer := &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: []*agentv1.IsletUpdateOffer{{Environment: id, Version: "2", Size: 8}}, IsletCatalogs: signedCatalog(t, private, "1", "2")}
	if r := call(ctx, offer); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
		t.Fatalf("manual renewal entered the automatic plan: %v, %s", r.IsletUpdatePlan, r.Error)
	}
	imposed := false
	var backup *policy.Setting[bool]
	s.applied = func() policy.Policy {
		return policy.Policy{Islets: map[string]policy.Islet{"bureau": {
			Image: "osixia/internet", Renew: &policy.Setting[bool]{Value: imposed, Imposed: true}, RenewBackup: backup,
			// Forbids what the person asks, never what the policy imposes.
			Resets: &policy.Setting[policy.Permission]{Value: false, Imposed: true},
		}}}
	}
	if r := call(ctx, offer); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
		t.Fatalf("disabled renewal entered the automatic plan: %v, %s", r.IsletUpdatePlan, r.Error)
	}
	imposed = true
	r := call(ctx, offer)
	if r.Error != "" || r.IsletUpdatePlan.GetDecision() != agentv1.IsletUpdatePlan_DECISION_ASK {
		t.Fatalf("notice not applied: %v", r)
	}
	if len(r.IsletUpdateCandidates) != 1 || !r.IsletUpdateCandidates[0].RenewImposed || !r.IsletUpdateCandidates[0].RenewBackup || r.IsletUpdateCandidates[0].RenewBackupImposed {
		t.Fatalf("renewal not communicated: %v", r.IsletUpdateCandidates)
	}
	if err := s.updates.state.Verified(strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(strings.Replace(string(testManifest), `"version":"1"`, `"version":"2"`, 1))
	automatic := &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: id,
		IsletRenew: true, IsletRenewAutomatic: true, IsletRenewKeep: true, IsletCatalogs: offer.IsletCatalogs,
		IsletManifest: manifest, IsletSignature: isletfile.Sign(manifest, private)}
	refused := func(reason string) {
		t.Helper()
		if r := call(ctx, automatic); r.Error == "" {
			t.Fatalf("automatic renewal authorized during %s", reason)
		}
		if _, ok := s.updates.state.Prepared(id); ok {
			t.Fatalf("authorization persisted during %s", reason)
		}
	}
	refused("notice")
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DEFER_ISLET_UPDATES})
	if r.Error != "" || r.IsletUpdatePlan.GetDecision() != agentv1.IsletUpdatePlan_DECISION_DEFERRED {
		t.Fatalf("deferral: %v", r)
	}
	r = call(ctx, offer)
	if r.Error != "" || r.IsletUpdatePlan.GetDecision() != agentv1.IsletUpdatePlan_DECISION_DEFERRED {
		t.Fatalf("new search lost deferral: %v", r)
	}
	refused("deferral")
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DOWNLOAD_UPDATES_NOW})
	if r.Error != "" || r.IsletUpdatePlan.GetDecision() != agentv1.IsletUpdatePlan_DECISION_DOWNLOAD {
		t.Fatalf("explicit download: %v", r)
	}
	imposed = false
	// The offer left out changes nothing of what was seen; the renewal
	// itself is refused.
	if r := call(ctx, offer); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_DOWNLOAD {
		t.Fatalf("an offer left out changed the plan: %v, %s", r.IsletUpdatePlan, r.Error)
	}
	refused("withdrawn policy")
	imposed = true
	// The download still carries the original choice when the rule changes.
	backup = &policy.Setting[bool]{Value: false, Imposed: true}
	refused("backup policy changed during download")
	backup = nil
	automatic.IsletRenewKeep = false
	refused("changed backup")
	automatic.IsletRenewKeep = true
	s.updates.setRunning([]string{id})
	refused("reopening")
	s.updates.setRunning(nil)
	// A plan for a different version cannot authorize this renewal.
	if _, err := s.updates.state.Plan(now, policy.Computer{}, []isletupdate.Offer{{Environment: id, Version: "3"}}); err != nil {
		t.Fatal(err)
	}
	refused("different version in plan")
	if r := call(ctx, offer); r.Error != "" {
		t.Fatal(r.Error)
	}
	if r := call(ctx, automatic); r.Error != "" {
		t.Fatalf("valid automatic renewal refused: %v", r)
	}
	if p, ok := s.updates.state.Prepared(id); !ok || !p.Renew || !p.Keep || p.Version != "2" {
		t.Fatalf("automatic renewal: %+v", p)
	}
}

// A stop between the two persistent writes must not replace the previous
// version again, nor make a disk used since then fresh again.
func TestRenewalCommitInterruptedAfterIdentity(t *testing.T) {
	s, _, _ := testIslets(t, true)
	e, err := s.trusted.Add(envlist.Identity{Person: "p1", System: "linux", Architecture: "amd64", Publisher: "osixia", Islet: "internet", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "updates.json")
	s.updates = &isletUpdates{state: isletupdate.OpenState(statePath)}
	p := isletupdate.Prepared{From: "1", Version: "2", Renew: true, Keep: true}
	if err = s.updates.state.Prepare(e.ID, p); err != nil {
		t.Fatal(err)
	}
	completeTestSwitch(t, s, e.ID)
	if err = s.trusted.Renewed(e.ID, "2", false, false, isletfile.Limits{}, "", "", true, 1); err != nil {
		t.Fatal(err)
	}
	if err = s.trusted.Opened([]string{e.ID}); err != nil {
		t.Fatal(err)
	}
	s.updates.state = isletupdate.OpenState(statePath)
	if err = s.commitIsletUpdate(e.ID, "2"); err != nil {
		t.Fatal(err)
	}
	after, _ := s.entry(e.ID)
	if after.Previous == nil || after.Previous.Version != "1" || after.Fresh {
		t.Fatalf("replayed renewal changed saved history: %+v", after)
	}
	if _, ok := s.updates.state.Prepared(e.ID); ok {
		t.Fatal("authorization not cleared")
	}
}

func completeTestSwitch(t *testing.T, s *islets, id string) {
	t.Helper()
	if err := s.updates.state.Begin(id); err != nil {
		t.Fatal(err)
	}
	if err := s.updates.state.Switched(id); err != nil {
		t.Fatal(err)
	}
}

// The searches are on the clock of osixia-atoll-agent (ARCHITECTURE.md 13.3,
// « Quand chercher »): the interface tells how each ended, and reads when
// the next is due.
func TestIsletUpdatesSearched(t *testing.T) {
	s, _, _ := testIslets(t, true)
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json")), session: os.Getuid(),
		now: func() time.Time { return now }, started: now}
	ctx := context.Background()
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES})
	if r.Error != "" || r.IsletUpdatePlan.GetNextSearchUnix() != now.Add(isletupdate.SearchFirst).Unix() {
		t.Fatalf("first search: %v", r)
	}
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES_SEARCHED})
	if r.Error != "" || r.IsletUpdatePlan.GetNextSearchUnix() != now.Add(isletupdate.SearchRetry).Unix() {
		t.Fatalf("after a search that did not end well: %v", r)
	}
	// The interface learns of the earlier deadline through its usual
	// watch, with no request to the agent to change it.
	now = now.Add(3 * time.Minute)
	s.updates.internetRestored()
	watch := withWatch(call, newChanges())
	r = watch(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WATCH})
	if r.Error != "" || r.IsletUpdatePlan.GetNextSearchUnix() != now.Unix() {
		t.Fatalf("retry due now: %v", r)
	}
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES_SEARCHED, IsletUpdatesEnded: true})
	every := time.Duration(policy.DefaultUpdateCheckHours) * time.Hour
	next := time.Unix(r.IsletUpdatePlan.GetNextSearchUnix(), 0)
	if r.Error != "" || next.Before(now.Add(every-every/20)) || next.After(now.Add(every+every/20)) {
		t.Fatalf("after a search that ended well: %v", r)
	}
}

func TestSystemOfferAndSearch(t *testing.T) {
	u := isletUpdates{systemRequired: true, state: isletupdate.OpenState(filepath.Join(t.TempDir(), "state"))}
	if u.searchEnded(true) {
		t.Fatal("unchecked system search")
	}
	if err := u.scheduleSystem("2026.12.2", false); err != nil {
		t.Fatal(err)
	}
	if !u.searchEnded(true) || u.searchEnded(true) {
		t.Fatal("search result must be consumed once")
	}
	if got := u.state.SystemOffer(); got != "2026.12.2" {
		t.Fatal(got)
	}
	if err := u.scheduleSystem("2026.12.2", true); err != nil {
		t.Fatal(err)
	}
	if u.searchEnded(true) {
		t.Fatal("preparation counted as a search")
	}
	if got := u.state.SystemOffer(); got != "" || u.systemPrepared != "2026.12.2" {
		t.Fatal(got)
	}
}

func TestIsletUpdateSources(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	second, other, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}, {Publisher: "osixia", Public: second}}
	s.keys = func() []isletfile.Key { return keys }
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json"))}
	id, err := s.add(t.Context(), testManifest, isletfile.Sign(testManifest, private), "")
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := s.entry(id)
	if entry.PublisherKey != hex.EncodeToString(public) {
		t.Fatal("initial public key not kept")
	}
	r := &agentv1.Request{IsletUpdateOffers: []*agentv1.IsletUpdateOffer{{Environment: id, Version: "2", Size: 1}},
		IsletCatalogs: signedCatalog(t, other, "2")}
	if _, plan, err := s.isletUpdates(r); err != nil || plan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
		t.Fatalf("second trusted key of the publisher offered a replacement: %v, %v", plan, err)
	}
	// The catalog of the original signer is last, beyond the former limit of eight.
	for i := 1; i < policy.MaxCatalogs-1; i++ {
		r.IsletCatalogs = append(r.IsletCatalogs, signedCatalog(t, other, strconv.Itoa(i+2))...)
	}
	r.IsletCatalogs = append(r.IsletCatalogs, signedCatalog(t, private, "2")...)
	if _, _, err := s.isletUpdates(r); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.offered(entry, make([]*agentv1.SignedCatalog, maxIsletCatalogs+1), policy.Policy{}, false); err != errIsletOffer {
		t.Fatal("unbounded batch")
	}
	none := func() {
		t.Helper()
		// A state that never saw the offer: left out, it adds nothing.
		s.updates.state = isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json"))
		if candidates, _, err := s.isletUpdates(&agentv1.Request{}); err != nil || len(candidates) != 0 {
			t.Fatalf("unexpected candidates %v, %v", candidates, err)
		}
		if _, plan, err := s.isletUpdates(r); err != nil || plan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
			t.Fatalf("ineligible offer accepted: %v, %v", plan, err)
		}
	}
	keys = keys[1:]
	none()
	keys = []isletfile.Key{{Publisher: "osixia", Public: public}}
	if err := s.trusted.SetReference(id, entry.Person, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	none()
	if err := s.trusted.Opened([]string{id}); err != nil {
		t.Fatal(err)
	}
	none()
	entry, _ = s.entry(id)
	if _, _, err := s.offered(entry, r.IsletCatalogs, policy.Policy{}, true); err == nil {
		t.Fatal("explicit renewal of a frozen islet")
	}
}

// largeCatalog is the catalog of publisher, its islet at the versions 1 to
// count, the last its latest.
func largeCatalog(t *testing.T, key ed25519.PrivateKey, publisher, islet string, count int) *agentv1.SignedCatalog {
	t.Helper()
	sum := strings.Repeat("a", 64)
	c := catalog.Catalog{Format: catalog.Format, Publisher: publisher, Name: publisher, Generated: time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)}
	for i := 1; i <= count; i++ {
		v := strconv.Itoa(i)
		c.Items = append(c.Items, catalog.Item{ID: islet, Islet: islet, Name: islet, Version: v, System: "linux", Architecture: "amd64", Size: 1, SHA256: sum,
			Parts: []catalog.Part{{Size: 1, SHA256: sum, URLs: []string{"https://example.org/" + islet + "/" + islet + "-" + v + ".atoll"}}}})
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return &agentv1.SignedCatalog{Catalog: raw, Signature: catalog.Sign(raw, key)}
}

// Two catalogs of 450 versions do not fit together in one request: the
// interface sends the first alone, staged, then the offers with the
// second. The offers decide once, with both catalogs; a search cut before
// its offers changes nothing, and its staged catalog does not count for
// the next one.
func TestIsletUpdatesStagedCatalogs(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	otherPublic, other, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.keys = func() []isletfile.Key {
		return []isletfile.Key{{Publisher: "osixia", Public: public}, {Publisher: "example", Public: otherPublic}}
	}
	ctx := context.Background()
	first, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "")
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(strings.Replace(string(testManifest), `"publisher":{"id":"osixia","islet":"internet"}`, `"publisher":{"id":"example","islet":"debian"}`, 1))
	second, err := s.add(ctx, manifest, isletfile.Sign(manifest, other), "")
	if err != nil {
		t.Fatal(err)
	}
	a, b := largeCatalog(t, private, "osixia", "internet", 450), largeCatalog(t, other, "example", "debian", 450)
	offers := []*agentv1.IsletUpdateOffer{{Environment: first, Version: "450", Size: 1}, {Environment: second, Version: "450", Size: 1}}
	size := func(catalogs ...*agentv1.SignedCatalog) int {
		return proto.Size(&agentv1.Request{ProtocolVersion: agentipc.Version, Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: offers, IsletCatalogs: catalogs})
	}
	if size(a, b) <= agentipc.MaxSize || size(a) > agentipc.MaxSize || size(b) > agentipc.MaxSize {
		t.Fatalf("sizes %d, %d, %d for %d", size(a, b), size(a), size(b), agentipc.MaxSize)
	}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	fresh := func() *isletupdate.State {
		u := &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json")), session: os.Getuid(),
			now: func() time.Time { return time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC) }}
		s.updates = u
		return u.state
	}
	stage := func(c *agentv1.SignedCatalog) {
		t.Helper()
		r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletCatalogs: []*agentv1.SignedCatalog{c}})
		if r.Error != "" || r.IsletUpdatePlan == nil || len(r.IsletUpdateCandidates) != 2 {
			t.Fatalf("staged: %v, %s", r.IsletUpdatePlan, r.Error)
		}
	}
	offer := func() *agentv1.Response {
		t.Helper()
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletUpdateOffers: offers, IsletCatalogs: []*agentv1.SignedCatalog{b}})
	}

	state := fresh()
	stage(a)
	if state.Mentions(first) || state.Mentions(second) {
		t.Fatal("a staged catalog decided")
	}
	if r := offer(); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_ASK {
		t.Fatalf("plan %v, %s", r.IsletUpdatePlan, r.Error)
	}
	if !state.Mentions(first) || !state.Mentions(second) {
		t.Fatal("an offer of the staged catalog left out")
	}
	// Taken by the offers, the staged catalog serves once.
	state = fresh()
	if r := offer(); r.Error != "" || state.Mentions(first) || !state.Mentions(second) {
		t.Fatalf("a staged catalog served twice: %s", r.Error)
	}

	// A search cut after its staged catalog: the next one starts by a
	// request without catalogs, which drops it.
	state = fresh()
	stage(a)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES}); r.Error != "" || r.IsletUpdatePlan.Decision != agentv1.IsletUpdatePlan_DECISION_NONE {
		t.Fatalf("plan %v, %s", r.IsletUpdatePlan, r.Error)
	}
	if state.Mentions(first) || state.Mentions(second) {
		t.Fatal("a search cut decided")
	}
	if r := offer(); r.Error != "" || state.Mentions(first) || !state.Mentions(second) {
		t.Fatalf("the catalog of a search cut counted: %s", r.Error)
	}

	// Staging is bounded, and beyond drops everything.
	s.updates.staged, s.updates.stagedBytes = nil, 0
	for range maxIsletCatalogs {
		stage(signedCatalog(t, private, "1")[0])
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletCatalogs: []*agentv1.SignedCatalog{a}}); r.Error == "" || len(s.updates.staged) != 0 {
		t.Fatalf("unbounded staging: %d", len(s.updates.staged))
	}
	big := &agentv1.SignedCatalog{Catalog: make([]byte, agentipc.MaxSize-1024)}
	for range maxStagedBytes / len(big.Catalog) {
		stage(big)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletCatalogs: []*agentv1.SignedCatalog{big}}); r.Error == "" || s.updates.stagedBytes != 0 {
		t.Fatalf("unbounded staged bytes: %d", s.updates.stagedBytes)
	}
}
