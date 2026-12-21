package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"github.com/osixia/atoll/contracts/catalog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/distribution"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

func catalogRequest(t *testing.T, c *agentv1.TrustedCatalog) *agentv1.Request {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	c.Key = key.Public().(ed25519.PublicKey)
	raw, err := json.Marshal(catalog.Catalog{Format: catalog.Format, Name: c.Name, Publisher: c.Publisher, Generated: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	return &agentv1.Request{Action: agentv1.Action_ACTION_ADD_CATALOG, Catalog: c, IsletCatalogs: []*agentv1.SignedCatalog{{Catalog: raw, Signature: catalog.Sign(raw, key)}}}
}

// testCatalogs are the catalogs of a person p1 whose space is open, kept
// sealed in a folder in memory, and the organisation, over.
func testCatalogs(t *testing.T, over *policy.Organization) (*ownCatalogs, memFiles, *personaldir.Sealer, func() policy.Organization) {
	t.Helper()
	dir := t.TempDir()
	sealer, err := personaldir.OpenSealer(filepath.Join(dir, "seal.key"), filepath.Join(dir, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	files := memFiles{}
	own := newOwnCatalogs()
	own.Reload(sealer.Seal(files, "p1"))
	return own, files, sealer, func() policy.Organization {
		if over == nil {
			return policy.Organization{}
		}
		return *over
	}
}

// A catalog trusted comes in every response, until it is removed; where
// islets may not be added, none is.
func TestCatalogs(t *testing.T) {
	// Those added, beside those preinstalled with this build, if any.
	added := func(r *agentv1.Response) []*agentv1.TrustedCatalog {
		var out []*agentv1.TrustedCatalog
		for _, c := range r.Catalogs {
			if !c.Builtin {
				out = append(out, c)
			}
		}
		return out
	}
	own, files, sealer, organization := testCatalogs(t, nil)
	allowed := true
	call := withCatalogs(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, own, func() bool { return allowed }, organization, servedCatalogs{})
	ctx := context.Background()
	c := &agentv1.TrustedCatalog{Url: "https://atoll.example.org/catalog.json", Publisher: "exemple", Name: "Exemple", ServerPin: strings.Repeat("a", 64), Key: bytes.Repeat([]byte{2}, 32)}
	bad := catalogRequest(t, c)
	bad.IsletCatalogs[0].Signature[9] ^= 1
	if r := call(ctx, bad); r.Error == "" || len(added(r)) != 0 {
		t.Fatal("invalid signature accepted")
	}
	for _, pin := range []string{"", "x", strings.Repeat("g", 64)} {
		bad := catalogRequest(t, c)
		bad.Catalog.ServerPin = pin
		if r := call(ctx, bad); r.Error == "" || len(added(r)) != 0 {
			t.Fatal("invalid pin accepted")
		}
	}
	c.ServerPin = strings.Repeat("a", 64)
	if r := call(ctx, catalogRequest(t, c)); r.Error != "" || len(added(r)) != 1 {
		t.Fatalf("add: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); len(added(r)) != 1 || added(r)[0].Publisher != "exemple" {
		t.Fatalf("snapshot: %v", r)
	}
	// Kept in the space of the person, sealed: read again when it opens.
	again := newOwnCatalogs()
	again.Reload(sealer.Seal(files, "p1"))
	if f := again.File(); len(f.Catalogs) != 1 || f.Catalogs[0].Publisher != "exemple" || f.Catalogs[0].ServerPin != c.ServerPin {
		t.Fatalf("space: %+v", f)
	}
	// No other key may speak for a preinstalled publisher.
	for _, b := range distribution.Trusted() {
		official := &agentv1.TrustedCatalog{Url: "https://autre.example.org/catalog.json", Publisher: b.Publisher, Name: b.Name, ServerPin: c.ServerPin, Key: bytes.Repeat([]byte{3}, 32)}
		if r := call(ctx, catalogRequest(t, official)); r.Error == "" {
			t.Fatalf("a key for %s accepted", b.Publisher)
		}
	}
	allowed = false
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_CATALOG, Catalog: c}); r.Error == "" {
		t.Fatal("removed where not permitted")
	}
	allowed = true
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_CATALOG, Catalog: &agentv1.TrustedCatalog{Url: c.Url}}); r.Error != "" || len(added(r)) != 0 {
		t.Fatalf("remove: %v", r)
	}
}

// The space closed, the catalogs of the person do not count, neither those
// added nor those removed, and none is added; their file changed by the
// session, or put back older, it is refused, as removed.
func TestCatalogsOfTheSpace(t *testing.T) {
	own, files, sealer, organization := testCatalogs(t, nil)
	key := bytes.Repeat([]byte{2}, 32)
	add := catalogtrust.Catalog{URL: "https://atoll.example.org/catalog.json", Publisher: "exemple", Name: "Exemple", ServerPin: strings.Repeat("a", 64), Key: key}
	if err := own.change(func(l *catalogtrust.List) error { return l.Add(add) }); err != nil {
		t.Fatal(err)
	}
	for _, b := range distribution.Trusted() {
		if b.URL == "" {
			continue
		}
		if err := own.change(func(l *catalogtrust.List) error { return l.Remove(b.URL) }); err != nil {
			t.Fatal(err)
		}
	}
	has := func(keys []isletfile.Key, publisher string) bool {
		for _, k := range keys {
			if k.Publisher == publisher {
				return true
			}
		}
		return false
	}
	preinstalled := len(trustedKeys(catalogtrust.File{}, organization(), nil))
	if keys := trustedKeys(own.File(), organization(), nil); !has(keys, "exemple") || len(keys) != preinstalled+1-removable() {
		t.Fatalf("open: %v", keys)
	}
	older := bytes.Clone(files[ownCatalogsFile])
	own.Reload(personaldir.Closed{})
	if keys := trustedKeys(own.File(), organization(), nil); has(keys, "exemple") || len(keys) != preinstalled {
		t.Fatalf("closed: %v", keys)
	}
	if err := own.change(func(l *catalogtrust.List) error { return l.Add(add) }); err == nil {
		t.Fatal("added while closed")
	}
	own.Reload(sealer.Seal(files, "p1"))
	if err := own.change(func(l *catalogtrust.List) error { return l.Remove(add.URL) }); err != nil {
		t.Fatal(err)
	}
	files[ownCatalogsFile] = older
	own.Reload(sealer.Seal(files, "p1"))
	if f := own.File(); !f.Empty() {
		t.Fatalf("older file taken: %+v", f)
	}
	files[ownCatalogsFile] = append(bytes.Clone(older[:len(older)-2]), "]}"...)
	own.Reload(sealer.Seal(files, "p1"))
	if f := own.File(); !f.Empty() {
		t.Fatalf("changed file taken: %+v", f)
	}
}

// removable counts the preinstalled catalogs with an address, which a
// person may remove.
func removable() int {
	n := 0
	for _, b := range distribution.Trusted() {
		if b.URL != "" {
			n++
		}
	}
	return n
}

// Where the organisation gives its catalog, no other catalog is added;
// removing one stays possible. A catalog whose key the organisation
// revokes is no longer listed.
func TestCatalogsFollowTheOrganization(t *testing.T) {
	over := &policy.Organization{}
	own, _, _, organization := testCatalogs(t, over)
	call := withCatalogs(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, own, func() bool { return true }, organization, servedCatalogs{})
	atelier := policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{{URL: "https://islets.atelier.example/v1/catalog.json", Publisher: "atelier", Key: hex.EncodeToString(bytes.Repeat([]byte{3}, 32))}}}
	ctx := context.Background()
	key := bytes.Repeat([]byte{2}, 32)
	c := &agentv1.TrustedCatalog{Url: "https://atoll.example.org/catalog.json", Publisher: "exemple", Name: "Exemple", ServerPin: strings.Repeat("a", 64), Key: key}
	listed := func(r *agentv1.Response) bool {
		for _, t := range r.Catalogs {
			if t.Publisher == "exemple" {
				return true
			}
		}
		return false
	}
	*over = atelier
	if r := call(ctx, catalogRequest(t, c)); r.Error == "" || listed(r) {
		t.Fatal("catalog added beside that of the organisation")
	}
	*over = policy.Organization{Name: "Famille"}
	if r := call(ctx, catalogRequest(t, c)); r.Error != "" || !listed(r) {
		t.Fatalf("add: %v", r)
	}
	*over = policy.Organization{RevokedKeys: []string{hex.EncodeToString(c.Key)}}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); listed(r) {
		t.Fatal("catalog of a revoked key listed")
	}
	*over = atelier
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_CATALOG, Catalog: &agentv1.TrustedCatalog{Url: c.Url}}); r.Error != "" {
		t.Fatalf("remove refused: %v", r.Error)
	}
}

// Where the organisation gives its catalog, it alone is trusted; its key
// verifies the islets added, and no other's.
func TestOrganizationCatalogAlone(t *testing.T) {
	own, _, _, _ := testCatalogs(t, nil)
	other := bytes.Repeat([]byte{2}, 32)
	if err := own.change(func(l *catalogtrust.List) error {
		return l.Add(catalogtrust.Catalog{URL: "https://atoll.example.org/catalog.json", Publisher: "exemple", Name: "Exemple", ServerPin: strings.Repeat("a", 64), Key: other})
	}); err != nil {
		t.Fatal(err)
	}
	org := bytes.Repeat([]byte{3}, 32)
	o := policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{{URL: "https://islets.atelier.example/v1/catalog.json", Publisher: "atelier", Key: hex.EncodeToString(org)}}}
	call := withCatalogs(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, own, func() bool { return true }, func() policy.Organization { return o }, servedCatalogs{})
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if len(r.Catalogs) != 1 || r.Catalogs[0].Publisher != "atelier" || r.Catalogs[0].Name != "Atelier" || !bytes.Equal(r.Catalogs[0].Key, org) {
		t.Fatalf("catalogs %v", r.Catalogs)
	}
	if keys := trustedKeys(own.File(), o, nil); len(keys) != 1 || keys[0].Publisher != "atelier" {
		t.Fatalf("keys %v", keys)
	}
	o.PublicCatalogs = nil
	if keys := trustedKeys(own.File(), o, nil); len(keys) != len(distribution.Trusted())+1 || keys[len(keys)-1].Publisher != "exemple" {
		t.Fatalf("keys of a computer of its own %v", keys)
	}
}

func TestPublicCatalogsAndOfficialSelection(t *testing.T) {
	saved := distribution.Catalogs
	defer func() { distribution.Catalogs = saved }()
	official := strings.Repeat("12", 32)
	distribution.Catalogs = []distribution.Catalog{
		{Name: "Osixia", Publisher: "osixia", URL: "https://islets.example.org/catalog.json", Key: official},
		{Name: "Autre", Publisher: "autre", URL: "https://autre.example.org/catalog.json", Key: strings.Repeat("13", 32)},
	}
	o := policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{
		{Publisher: "atelier", URL: "https://atelier.example.org/catalog.json", Key: strings.Repeat("14", 32)},
		{Publisher: "osixia"},
	}}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	own := catalogtrust.File{Removed: []string{"osixia"}}
	given := givenCatalogs(givenPolicies(bytes.Repeat([]byte{5}, 32))("p1"))
	list := trustedNow(own, o, given)
	if len(list) != 3 || list[0].Publisher != "atelier" || list[1].Publisher != "osixia" || !list[1].Builtin || list[1].URL != distribution.Catalogs[0].URL || hex.EncodeToString(list[1].Key) != official || !list[2].Given {
		t.Fatalf("catalogs %+v", list)
	}
	if keys := commonCatalogKeys(o); len(keys) != 2 {
		t.Fatalf("public keys %+v", keys)
	}
	o.RevokedKeys = []string{official}
	if keys := trustedKeys(own, o, given); len(keys) != 2 || keys[0].Publisher != "atelier" || keys[1].Publisher != "prive" {
		t.Fatalf("revocation %+v", keys)
	}
	distribution.Catalogs[0].Key = ""
	o.RevokedKeys = nil
	o.PublicCatalogs = o.PublicCatalogs[1:]
	if keys := commonCatalogKeys(o); len(keys) != 0 || o.CatalogsAddable() {
		t.Fatal("missing official key restored default catalogs")
	}
}
