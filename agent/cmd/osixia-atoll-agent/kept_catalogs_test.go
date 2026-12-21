package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
)

// signKept writes in dir a catalogue of publisher signed by key, named
// name, and gives its bytes.
func signKept(t *testing.T, dir, publisher, name string, key ed25519.PrivateKey) string {
	t.Helper()
	raw, err := json.Marshal(catalog.Catalog{Format: catalog.Format, Publisher: publisher, Name: name, Generated: time.Now().UTC().Truncate(time.Second), Items: []catalog.Item{}})
	if err != nil {
		t.Fatal(err)
	}
	writeKept(t, filepath.Join(dir, catalog.File), string(raw))
	writeKept(t, filepath.Join(dir, catalog.SignatureFile), string(catalog.Sign(raw, key)))
	return string(raw)
}

// organizationOf gives the catalogue of publisher, of key, to the
// organisation.
func organizationOf(publisher string, key ed25519.PrivateKey) policy.Organization {
	return policy.Organization{PublicCatalogs: []policy.OrganizationCatalog{{URL: "https://islets.atelier.example/v1/catalog.json", Publisher: publisher, Key: hex.EncodeToString(key.Public().(ed25519.PublicKey))}}}
}

func keptRead(path string, offset uint64, length uint32) *agentv1.Request {
	return &agentv1.Request{Action: agentv1.Action_ACTION_USB_READ, UsbFile: &agentv1.UsbFile{BusId: installmedia.KeptCatalogsBus, Path: path}, UsbOffset: offset, UsbLength: length}
}

func writeKept(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The catalogues kept with the organization file are offered as those of
// the computer: the folder itself, then its subfolders that hold one, by
// name; their files read by parts, unread, only those a key gives, never
// out of their folders.
func TestKeptCatalogs(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	org := t.TempDir()
	dir := filepath.Join(org, installmedia.OrganizationCatalogsDir)
	root := signKept(t, dir, "atelier", "racine", key)
	b := signKept(t, filepath.Join(dir, "b"), "atelier", "b", key)
	writeKept(t, filepath.Join(dir, "b", "debian.atoll.0"), "0123456789")
	a := signKept(t, filepath.Join(dir, "a"), "atelier", "a", key)
	writeKept(t, filepath.Join(dir, "a", "notes.txt"), "pas un fichier d’îlot")
	writeKept(t, filepath.Join(dir, "sans", "debian.atoll"), "pas de catalogue")
	writeKept(t, filepath.Join(org, "secret.atoll"), "hors du dossier")
	if err := os.Symlink(filepath.Join(dir, "a"), filepath.Join(dir, "c")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(org, "secret.atoll"), filepath.Join(dir, "a", "lien.atoll")); err != nil {
		t.Fatal(err)
	}
	passed := false
	kept := &keptCatalogs{dir: dir, organization: func() policy.Organization { return organizationOf("atelier", key) }}
	call := func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if keptCatalogsRead(r) {
			return kept.read(r)
		}
		passed = true
		return &agentv1.Response{}
	}
	read := func(r *agentv1.Request) *agentv1.Response { return call(context.Background(), r) }

	for path, want := range map[string]string{"0/" + catalog.File: root, "1/" + catalog.File: a, "2/" + catalog.File: b} {
		if got := read(keptRead(path, 0, maxIsletPart)); got.Error != "" || string(got.UsbData) != want {
			t.Fatalf("%s: %+v", path, got)
		}
	}
	if got := read(keptRead("2/debian.atoll.0", 4, 3)); got.Error != "" || string(got.UsbData) != "456" {
		t.Fatalf("part: %+v", got)
	}
	if got := read(keptRead("2/debian.atoll.0", 10, 3)); got.Error != "" || len(got.UsbData) != 0 {
		t.Fatalf("end: %+v", got)
	}
	for _, path := range []string{
		"3/" + catalog.File,    // a link to a folder is no catalogue, nor one without its file
		"1/notes.txt",          // not a file a key gives
		"1/lien.atoll",         // a link
		"1/../../secret.atoll", // out of its folder
		"0/../secret.atoll",    //
		"01/" + catalog.File,   // one name for each
		"-1/" + catalog.File,   //
		"16/" + catalog.File,   // past the bound
		catalog.File,           // no catalogue named
		"0/a/" + catalog.File,  // a file of its folder only
	} {
		if got := read(keptRead(path, 0, 64)); got.Error == "" || len(got.UsbData) != 0 {
			t.Fatalf("%s: %+v", path, got)
		}
	}
	for name, r := range map[string]*agentv1.Request{"no length": keptRead("0/"+catalog.File, 0, 0), "too long": keptRead("0/"+catalog.File, 0, maxIsletPart+1)} {
		if got := read(r); got.Error == "" {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	if passed {
		t.Fatal("a reading of the kept catalogues went on to the keys")
	}
	// A key's file goes on to the keys.
	read(&agentv1.Request{Action: agentv1.Action_ACTION_USB_READ, UsbFile: &agentv1.UsbFile{BusId: "1-1", Path: "sda1/" + catalog.File}, UsbLength: 64})
	if !passed {
		t.Fatal("a key's file not read on the keys")
	}
}

// withOrganizationFile serves the kept catalogues, under the organisation
// of the moment; a key's file goes on to the keys.
func TestKeptCatalogsServed(t *testing.T) {
	org := t.TempDir()
	_, key, _ := ed25519.GenerateKey(nil)
	signKept(t, filepath.Join(org, installmedia.OrganizationCatalogsDir), "atelier", "Atelier", key)
	call := withOrganizationFile(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{Error: "keys"}
	}, nil, func() storageFiles { return nil }, org, nil, nil, func() bool { return false }, servedCatalogs{})
	// No policy here: no organisation catalogue, the preinstalled ones only.
	if got := call(context.Background(), keptRead("0/"+catalog.File, 0, 64)); got.Error == "" || got.Error == "keys" {
		t.Fatalf("%+v", got)
	}
	if got := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_READ, UsbFile: &agentv1.UsbFile{BusId: "1-1", Path: "sda1/" + catalog.File}, UsbLength: 64}); got.Error != "keys" {
		t.Fatalf("%+v", got)
	}
}

// Only the public catalogues are given, to every person: signed by the key
// of a catalogue of the whole computer. A private one, which no policy
// gives yet, is given to nobody, nor counted; a change of the organisation
// counts at once, the trust asked again.
func TestKeptCatalogsPublicOnly(t *testing.T) {
	_, orgKey, _ := ed25519.GenerateKey(nil)
	_, privateKey, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	signKept(t, filepath.Join(dir, "a-prive"), "prive", "Privé", privateKey)
	public := signKept(t, filepath.Join(dir, "b-public"), "atelier", "Atelier", orgKey)
	writeKept(t, filepath.Join(dir, "a-prive", "secret.atoll"), "secret")
	writeKept(t, filepath.Join(dir, "c-faux", catalog.File), "pas signé")
	o := organizationOf("atelier", orgKey)
	k := &keptCatalogs{dir: dir, organization: func() policy.Organization { return o }}
	if got := k.read(keptRead("0/"+catalog.File, 0, maxIsletPart)); got.Error != "" || string(got.UsbData) != public {
		t.Fatalf("public: %+v", got)
	}
	for _, path := range []string{"1/" + catalog.File, "1/secret.atoll", "2/" + catalog.File} {
		if got := k.read(keptRead(path, 0, 64)); got.Error == "" || len(got.UsbData) != 0 {
			t.Fatalf("%s: %+v", path, got)
		}
	}
	// The organisation now gives the other catalogue: it alone is public.
	o = organizationOf("prive", privateKey)
	if got := k.read(keptRead("0/secret.atoll", 0, 64)); got.Error != "" || string(got.UsbData) != "secret" {
		t.Fatalf("now public: %+v", got)
	}
	if got := k.read(keptRead("1/"+catalog.File, 0, 64)); got.Error == "" {
		t.Fatalf("no longer public: %+v", got)
	}
	// Its key revoked: given to nobody.
	o.RevokedKeys = []string{hex.EncodeToString(privateKey.Public().(ed25519.PublicKey))}
	if got := k.read(keptRead("0/"+catalog.File, 0, 64)); got.Error == "" {
		t.Fatalf("revoked: %+v", got)
	}
}

// Without the folder, as on a computer not installed from an
// organization's ISO with catalogues, nothing is offered.
func TestKeptCatalogsMissing(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	k := &keptCatalogs{dir: filepath.Join(t.TempDir(), installmedia.OrganizationCatalogsDir), organization: func() policy.Organization { return organizationOf("atelier", key) }}
	if got := k.read(keptRead("0/"+catalog.File, 0, 64)); got.Error == "" {
		t.Fatalf("%+v", got)
	}
	// Found later, it is read.
	raw := signKept(t, k.dir, "atelier", "Atelier", key)
	if got := k.read(keptRead("0/"+catalog.File, 0, maxIsletPart)); got.Error != "" || string(got.UsbData) != raw {
		t.Fatalf("%+v", got)
	}
}

// More catalogues than the bound: the first ones in order only.
func TestKeptCatalogsBounded(t *testing.T) {
	k := &keptCatalogs{dir: t.TempDir()}
	for i := range installmedia.MaxKeptCatalogs + 2 {
		writeKept(t, filepath.Join(k.dir, string(rune('a'+i)), catalog.File), string(rune('a'+i)))
	}
	folders, err := k.list()
	if err != nil || len(folders) != installmedia.MaxKeptCatalogs || folders[0] != "a" {
		t.Fatalf("%v %v", folders, err)
	}
}

func TestKeptPublicCatalogsFollowOrganization(t *testing.T) {
	dir := t.TempDir()
	o := policy.Organization{Name: "Atelier"}
	for _, publisher := range []string{"atelier", "outils"} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		signKept(t, filepath.Join(dir, publisher), publisher, publisher, priv)
		o.PublicCatalogs = append(o.PublicCatalogs, policy.OrganizationCatalog{Publisher: publisher, URL: "https://" + publisher + ".example.org/catalog.json", Key: hex.EncodeToString(pub)})
	}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	k := &keptCatalogs{dir: dir, organization: func() policy.Organization { return o }}
	if got, err := k.visible(); err != nil || len(got) != 2 {
		t.Fatalf("catalogs %v: %v", got, err)
	}
	o.RevokedKeys = []string{o.PublicCatalogs[0].Key}
	if got, err := k.visible(); err != nil || len(got) != 1 || got[0] != "outils" {
		t.Fatalf("after revocation %v: %v", got, err)
	}
}
