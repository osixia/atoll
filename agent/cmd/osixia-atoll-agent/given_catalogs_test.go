package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/transferstate"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

const givenURL = "https://islets.prive.example/v1/catalog.json"

func hasKey(keys []isletfile.Key, publisher string) bool {
	return slices.ContainsFunc(keys, func(k isletfile.Key) bool { return k.Publisher == publisher })
}

// givenPolicies gives the private catalog of key to the person p1 alone.
func givenPolicies(key []byte) func(string) policy.Policy {
	return func(person string) policy.Policy {
		if person != "p1" {
			return policy.Policy{}
		}
		return policy.Policy{Catalogs: map[string]policy.PrivateCatalog{"prive": {URL: givenURL, Name: "Privé", Key: hex.EncodeToString(key)}}}
	}
}

func givenStore(t *testing.T, key []byte) *policystore.Store {
	t.Helper()
	store, err := policystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Set("p1", givenPolicies(key)("p1")); err != nil {
		t.Fatal(err)
	}
	return store
}

// The private catalog the policy of the person served gives: trusted for
// her alone, neither removed nor taken by her, its token kept in her space
// and given to her session alone, her space open, and never in another
// response.
func TestGivenCatalogs(t *testing.T) {
	own, _, _, organization := testCatalogs(t, nil)
	person, open := "p1", true
	key := bytes.Repeat([]byte{5}, 32)
	space := memFiles{}
	tokens := newGivenTokens()
	tokens.Reload(space)
	store := givenStore(t, key)
	served := servedCatalogs{person: func() string { return person }, policy: store.Effective, store: store, open: func() bool { return open }, tokens: tokens}
	call := withCatalogs(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, own, func() bool { return true }, organization, served)
	ctx := context.Background()
	set := func(address, token string) *agentv1.Response {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_CATALOG_TOKEN, Catalog: &agentv1.TrustedCatalog{Url: address}, CatalogToken: token})
	}
	// Kept only for a catalog given, valid, her space open.
	for name, refused := range map[string]func() string{
		"not given":    func() string { return set("https://ailleurs.example/catalog.json", "deploy:s3cret").Error },
		"invalid":      func() string { return set(givenURL, "un jeton").Error },
		"space closed": func() string { open = false; return set(givenURL, "deploy:s3cret").Error },
		"nobody":       func() string { person = ""; return set(givenURL, "deploy:s3cret").Error },
	} {
		if refused() == "" || len(space) != 0 {
			t.Fatalf("%s: kept %v", name, space)
		}
		person, open = "p1", true
	}
	if r := set(givenURL, "deploy:s3cret"); r.Error != "" || strings.Contains(r.String(), "s3cret") {
		t.Fatalf("set: %v", r)
	}
	if !bytes.Contains(space[transferstate.GivenCatalogTokens], []byte("deploy:s3cret")) {
		t.Fatalf("not in the space: %v", space)
	}
	// Read again when the space opens again.
	tokens.Reload(personaldir.Closed{})
	if tokens.token(givenURL) != "" {
		t.Fatal("token while the space is closed")
	}
	tokens.Reload(space)
	given := func(r *agentv1.Response) *agentv1.TrustedCatalog {
		for _, c := range r.Catalogs {
			if c.Given {
				return c
			}
		}
		return nil
	}
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if c := given(r); c == nil || c.Url != givenURL || c.Publisher != "prive" || c.Name != "Privé" || !bytes.Equal(c.Key, key) || c.Builtin {
		t.Fatalf("given: %v", r.Catalogs)
	}
	if strings.Contains(r.String(), "s3cret") || r.CatalogToken != "" {
		t.Fatal("token in a response")
	}
	if keys := trustedKeys(own.File(), organization(), served.given()); !hasKey(keys, "prive") {
		t.Fatalf("keys: %v", keys)
	}
	ask := func(address string) *agentv1.Response {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CATALOG_TOKEN, Catalog: &agentv1.TrustedCatalog{Url: address}})
	}
	if r := ask(givenURL); r.Error != "" || r.CatalogToken != "deploy:s3cret" {
		t.Fatalf("token: %v", r)
	}
	// A second public catalog taking the same address must not receive
	// a token, even with an explicit HTTPS port or a different host case.
	public := policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{
		{Publisher: "atelier", URL: "https://atelier.example.org/catalog.json", Key: strings.Repeat("12", 32)},
		{Publisher: "outils", URL: "https://ISLETS.prive.example:443/v1/catalog.json", Key: strings.Repeat("13", 32)},
	}}
	if err := public.Validate(); err != nil {
		t.Fatal(err)
	}
	if token, err := served.token(&agentv1.TrustedCatalog{Url: givenURL}, own.File(), public); err == nil || token != "" {
		t.Fatal("private token available for public catalog")
	}
	// Taken away, it is no longer given.
	if r := set(givenURL, ""); r.Error != "" || ask(givenURL).CatalogToken != "" {
		t.Fatalf("taken away: %v", r)
	}
	if r := set(givenURL, "deploy:s3cret"); r.Error != "" {
		t.Fatalf("set again: %v", r)
	}
	for name, refused := range map[string]func(){
		"another address":   func() {},
		"space closed":      func() { open = false },
		"another person":    func() { open, person = true, "p2" },
		"nobody served yet": func() { person = "" },
	} {
		refused()
		address := givenURL
		if name == "another address" {
			address = "https://ailleurs.example/catalog.json"
		}
		if r := ask(address); r.Error == "" || r.CatalogToken != "" {
			t.Fatalf("%s: %v", name, r)
		}
		person, open = "p1", true
	}
	// Another person neither trusts it nor sees it.
	person = "p2"
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); given(r) != nil {
		t.Fatalf("p2: %v", r.Catalogs)
	}
	if keys := trustedKeys(own.File(), organization(), served.given()); hasKey(keys, "prive") {
		t.Fatal("p2 trusts the catalog of p1")
	}
	person = "p1"
	// The person neither removes it nor adds another of its publisher.
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_CATALOG, Catalog: &agentv1.TrustedCatalog{Url: givenURL}}); r.Error == "" || given(r) == nil {
		t.Fatalf("removed: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_CATALOG, Catalog: &agentv1.TrustedCatalog{Url: "https://autre.example/catalog.json", Publisher: "prive", Name: "Autre", Key: bytes.Repeat([]byte{6}, 32)}}); r.Error == "" {
		t.Fatalf("added: %v", r)
	}
}

// Where the organisation gives its catalog, the list is it, and the
// private catalogs the policy gives, of the organisation too; one that
// takes its publisher is left out.
func TestGivenCatalogsBesideOrganization(t *testing.T) {
	own, _, _, _ := testCatalogs(t, nil)
	org := bytes.Repeat([]byte{3}, 32)
	o := policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{{URL: "https://islets.atelier.example/v1/catalog.json", Publisher: "atelier", Key: hex.EncodeToString(org)}}}
	given := givenCatalogs(givenPolicies(bytes.Repeat([]byte{5}, 32))("p1"))
	list := trustedNow(own.File(), o, given)
	if len(list) != 2 || list[0].Publisher != "atelier" || list[1].Publisher != "prive" || !list[1].Given {
		t.Fatalf("list: %+v", list)
	}
	if keys := commonCatalogKeys(o); len(keys) != 1 || keys[0].Publisher != "atelier" || !bytes.Equal(keys[0].Public, org) {
		t.Fatalf("unexpected common keys: %v", keys)
	}
	revoked := o
	revoked.RevokedKeys = []string{o.PublicCatalogs[0].Key}
	if len(commonCatalogKeys(revoked)) != 0 {
		t.Fatal("revoked organization key authorizes common storage")
	}
	given[0].Publisher = "atelier"
	if list := trustedNow(own.File(), o, given); len(list) != 1 || list[0].Given {
		t.Fatalf("publisher of the organisation taken: %+v", list)
	}
	// One of the person with the publisher of a given one gives way to it.
	if err := own.change(func(l *catalogtrust.List) error {
		return l.Add(catalogtrust.Catalog{URL: "https://perso.example/catalog.json", Publisher: "prive", Name: "Perso", ServerPin: strings.Repeat("a", 64), Key: bytes.Repeat([]byte{7}, 32)})
	}); err != nil {
		t.Fatal(err)
	}
	list = trustedNow(own.File(), policy.Organization{}, givenCatalogs(givenPolicies(bytes.Repeat([]byte{5}, 32))("p1")))
	n := 0
	for _, c := range list {
		if c.Publisher == "prive" {
			n++
			if !c.Given {
				t.Fatalf("the catalog of the person kept: %+v", c)
			}
		}
	}
	if n != 1 {
		t.Fatalf("list: %+v", list)
	}
}

// A kept catalogue signed by the key of a private catalog the policy of
// the person served gives is hers alone: given and counted for her, the
// others knowing nothing of it.
func TestKeptCatalogsGiven(t *testing.T) {
	_, orgKey, _ := ed25519.GenerateKey(nil)
	public, privateKey, _ := ed25519.GenerateKey(nil)
	dir := filepath.Join(t.TempDir(), installmedia.OrganizationCatalogsDir)
	pub := signKept(t, filepath.Join(dir, "a"), "atelier", "Public", orgKey)
	priv := signKept(t, filepath.Join(dir, "b"), "prive", "Privé", privateKey)
	person := "p1"
	served := servedCatalogs{person: func() string { return person }, policy: givenPolicies(public)}
	k := &keptCatalogs{dir: dir, organization: func() policy.Organization { return organizationOf("atelier", orgKey) }, given: served.given}
	read := func(path string) *agentv1.Response { return k.read(keptRead(path, 0, maxIsletPart)) }
	if r := read("0/" + catalog.File); string(r.UsbData) != pub {
		t.Fatalf("p1, public: %+v", r)
	}
	if r := read("1/" + catalog.File); string(r.UsbData) != priv {
		t.Fatalf("p1, private: %+v", r)
	}
	person = "p2"
	if r := read("0/" + catalog.File); string(r.UsbData) != pub {
		t.Fatalf("p2, public: %+v", r)
	}
	if r := read("1/" + catalog.File); r.Error == "" || len(r.UsbData) != 0 {
		t.Fatalf("p2 reads the private one: %+v", r)
	}
	person = ""
	if r := read("1/" + catalog.File); r.Error == "" {
		t.Fatalf("nobody served reads the private one: %+v", r)
	}
}

func TestGivenCatalogTokenMDM(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	store := givenStore(t, key)
	tokens := newGivenTokens()
	space := memFiles{}
	tokens.Reload(space)
	served := servedCatalogs{store: store, policy: store.Effective, person: func() string { return "p1" }, open: func() bool { return true }, tokens: tokens}
	c := &agentv1.TrustedCatalog{Url: givenURL}
	anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
	document, err := json.Marshal(givenPolicies(key)("p1"))
	if err != nil {
		t.Fatal(err)
	}
	for i, lock := range []policy.Lock{"", policy.LockPerson, policy.LockAll, ""} {
		locks := map[string]policy.Lock{"catalogs": policy.LockAll}
		if lock != "" {
			locks[policy.CatalogTokensLock] = lock
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMPerson, Person: "p1", Revision: uint64(i + 1), Locks: locks, Document: document}, testMDMKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		shown := store.ShownPolicy("p1")
		if shown.Locked[policy.CatalogTokensLock] != lock || shown.Validate() != nil {
			t.Fatalf("bad locks: %v", shown.Locked)
		}
		if _, err := store.Set("p1", policy.Policy{}); !errors.Is(err, policy.ErrLockedByOrganization) {
			t.Fatalf("catalog removal: %v", err)
		}
		imported := false
		if err := store.WithCatalogTokens("p1", policy.Import, func(policy.Policy) error { imported = true; return nil }); err != nil || imported != (lock == "") {
			t.Fatalf("import under %q: %v, %v", lock, imported, err)
		}
		if lock == policy.LockAll {
			for _, value := range []string{"deploy:replacement", ""} {
				if err := served.setToken(c, value); !errors.Is(err, policy.ErrLockedByOrganization) {
					t.Fatalf("token change: %v", err)
				}
				tokens.Reload(space)
				if tokens.token(givenURL) != "deploy:original" {
					t.Fatal("locked token changed")
				}
			}
		} else {
			if err := served.setToken(c, ""); err != nil {
				t.Fatal(err)
			}
			if err := served.setToken(c, "deploy:original"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A transfer may be staged before the MDM locks the tokens, then resumed.
func TestGivenCatalogTokenRestore(t *testing.T) {
	dir := t.TempDir()
	sealer, err := personaldir.OpenSealer(filepath.Join(dir, "seal.key"), filepath.Join(dir, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	id := "p1"
	space := filepath.Join(dir, id)
	if err := os.Mkdir(space, 0700); err != nil {
		t.Fatal(err)
	}
	folder, err := personaldir.Open(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	kept := []byte(`{"` + givenURL + `":"deploy:kept"}`)
	incoming := []byte(`{"` + givenURL + `":"deploy:incoming"}`)
	if err := folder.Write(transferstate.GivenCatalogTokens, kept); err != nil {
		t.Fatal(err)
	}
	store := givenStore(t, bytes.Repeat([]byte{5}, 32))
	v := &vaults{uid: uint32(os.Getuid())}
	v.open.Store(true)
	tr := &policyTransfer{store: store, person: func() string { return id }, vaults: v, sealer: sealer, pending: &pendingImports{spaces: dir}}
	doc, err := json.Marshal(store.Effective(id))
	if err != nil {
		t.Fatal(err)
	}
	anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
	for i, locked := range []bool{true, false} {
		staged, err := json.Marshal(transferredState{Agent: transferstate.State{transferstate.GivenCatalogTokens: incoming}})
		if err != nil {
			t.Fatal(err)
		}
		if err := sealer.Seal(folder, id).Write(transferStateFile, staged); err != nil {
			t.Fatal(err)
		}
		locks := map[string]policy.Lock{"catalogs": policy.LockAll}
		want := incoming
		if locked {
			locks[policy.CatalogTokensLock] = policy.LockAll
			want = kept
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Person: id, Kind: policy.MDMPerson, Revision: uint64(i + 1), Locks: locks, Document: doc}, testMDMKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := tr.completePersonalState(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got, err := folder.Read(transferstate.GivenCatalogTokens, 4096); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restore locked=%t: wrong token or read error %v", locked, err)
		}
	}
}
