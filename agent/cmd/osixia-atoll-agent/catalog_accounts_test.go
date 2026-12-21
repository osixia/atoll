package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// A signed catalog carries the same proof online and on removable media.
// A file taken alone from a key has only the signature of its manifest.
func TestCatalogRevocationAcrossAccounts(t *testing.T) {
	publishers := []string{"atelier", "bureau", "prive"}
	org := policy.Organization{Name: "Exemple"}
	keys := map[string]ed25519.PrivateKey{}
	for _, name := range publishers {
		public, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = key
		if name != "prive" {
			org.PublicCatalogs = append(org.PublicCatalogs, policy.OrganizationCatalog{Publisher: name, URL: "https://" + name + ".example.org/catalog.json", Key: hex.EncodeToString(public)})
		}
	}
	if err := org.Validate(); err != nil {
		t.Fatal(err)
	}
	store := givenStore(t, keys["prive"].Public().(ed25519.PublicKey))
	if _, err := store.SetOrganization(org); err != nil {
		t.Fatal(err)
	}
	s, _, _ := testIslets(t, true)
	own, _, _, _ := testCatalogs(t, nil)
	person := "p1"
	s.person = func() string { return person }
	served := servedCatalogs{person: s.person, policy: store.Effective}
	snapshot := withCatalogs(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{}
	}, own, s.allowed, store.Organization, served)
	s.applied = func() policy.Policy { return store.Effective(person) }
	s.keys = func() []isletfile.Key { return trustedKeys(own.File(), store.Organization(), served.given()) }
	s.commonKeys = func() []isletfile.Key { return commonCatalogKeys(store.Organization()) }
	s.revokedKeys = func() []string { return store.Organization().RevokedKeys }
	s.verifiedOnly = func() bool { return !s.applied().UnverifiedAccepted(store.Organization()) }
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json")), session: os.Getuid()}

	version := func(name, v string) *agentv1.Request {
		t.Helper()
		raw, disk, print := imageFile(t, name+v, func(m map[string]any) {
			m["publisher"] = isletfile.Publisher{ID: name, Islet: "internet"}
			m["version"] = v
		})
		item := catalog.Item{ID: "internet", Name: "Internet", Islet: "internet", Version: v, System: "linux", Architecture: "amd64", Disk: print, Size: 1, SHA256: print,
			Parts: []catalog.Part{{Size: 1, SHA256: print, URLs: []string{"internet.atoll"}}}}
		body, err := json.Marshal(catalog.Catalog{Format: catalog.Format, Name: name, Publisher: name, Generated: time.Now().UTC(), Items: []catalog.Item{item}})
		if err != nil {
			t.Fatal(err)
		}
		proof := &agentv1.SignedCatalog{Catalog: body, Signature: catalog.Sign(body, keys[name])}
		return &agentv1.Request{IsletManifest: raw, IsletSignature: isletfile.Sign(raw, keys[name]), IsletDiskPath: disk, IsletCatalogs: []*agentv1.SignedCatalog{proof}}
	}
	add := func(name string, want bool) string {
		t.Helper()
		list := snapshot(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).Catalogs
		listed := false
		for _, c := range list {
			if c.Publisher == name {
				listed = true
				if c.Given != (name == "prive") || c.Url == "" {
					t.Fatalf("%s: wrong source for %s", person, name)
				}
			}
		}
		if listed != want {
			t.Fatalf("%s: visibility of %s is %t", person, name, listed)
		}
		r := version(name, "1")
		var id string
		for _, proof := range [][]*agentv1.SignedCatalog{nil, r.IsletCatalogs} {
			var err error
			id, err = s.add(t.Context(), r.IsletManifest, r.IsletSignature, "", proof...)
			if (err == nil) != want {
				t.Fatalf("%s adding %s with %d catalogs: %v", person, name, len(proof), err)
			}
			if name == "atelier" && !want && !errors.Is(err, isletfile.ErrRevoked) {
				t.Fatalf("revoked signer: %v", err)
			}
			if want {
				e, ok := s.entry(id)
				if !ok || e.Person != person || e.Publisher != name || (e.CatalogGenerated != 0) != (len(proof) > 0) {
					t.Fatalf("wrong attribution: %+v", e)
				}
			}
		}
		return id
	}
	ids := map[string]map[string]string{}
	for _, person = range []string{"p1", "p2"} {
		ids[person] = map[string]string{}
		for _, name := range publishers {
			ids[person][name] = add(name, name != "prive" || person == "p1")
		}
	}
	// Both accounts already have the signed offers when the key is revoked.
	updates := make(map[string]*agentv1.Request)
	for _, name := range publishers {
		updates[name] = version(name, "2")
	}
	org.RevokedKeys = []string{org.PublicCatalogs[0].Key}
	if _, err := store.SetOrganization(org); err != nil {
		t.Fatal(err)
	}
	for _, person = range []string{"p2", "p1"} {
		for _, name := range publishers {
			allowed := name != "atelier" && (name != "prive" || person == "p1")
			add(name, allowed)
			id := ids[person][name]
			if id == "" {
				continue
			}
			update := updates[name]
			update.Environment = id
			if err := s.updateIslet(update); (err == nil) != allowed {
				t.Fatalf("%s updating %s: %v", person, name, err)
			}
			if allowed {
				completeTestSwitch(t, s, id)
				if err := s.commitIsletUpdate(id, "2"); err != nil {
					t.Fatal(err)
				}
			}
			if e, ok := s.entry(id); !ok || allowed && e.Version != "2" || !allowed && e.Version != "1" {
				t.Fatalf("%s %s version %s", person, name, e.Version)
			}
		}
	}
}
