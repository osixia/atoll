package policy

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/distribution"
)

func TestPublicCatalogs(t *testing.T) {
	saved := distribution.Catalogs
	t.Cleanup(func() { distribution.Catalogs = saved })
	distribution.Catalogs = []distribution.Catalog{
		{Publisher: "first", URL: "https://first.example/catalog.json", Key: catalogKey},
		{Publisher: "future", URL: "https://future.example/catalog.json"},
		{Publisher: "files", Key: catalogKey},
	}
	const doc = `{"name":"Atelier","publicCatalogs":[{"publisher":"first"},{"publisher":"future"},{"url":"https://other.example/catalog.json","publisher":"other","key":"` + catalogKey + `"}]}`
	o, err := ParseOrganization([]byte(doc))
	if err != nil || len(o.PublicCatalogs) != 3 || o.CatalogsAddable() || (Policy{}).UnverifiedAccepted(o) {
		t.Fatalf("public catalogs: %+v, %v", o, err)
	}
	for i, c := range o.PublicCatalogs {
		d, ok := c.Preinstalled()
		if ok != (i < 2) || ok && d != distribution.Catalogs[i] {
			t.Fatalf("preinstalled %d: %+v, %t", i, d, ok)
		}
		if key := hex.EncodeToString(c.PublicKey()); i == 1 && key != "" || i != 1 && key != catalogKey {
			t.Fatalf("wrong key for %s", c.Publisher)
		}
	}
	if raw, err := json.Marshal(o); err != nil || string(raw) != doc {
		t.Fatalf("selection changed on write: %s, %v", raw, err)
	}
	managed := ResolveOrganization(Organization{}, &o, true)
	if managed.Locked["publicCatalogs"] != LockAll || managed.CatalogsAddable() {
		t.Fatal("MDM catalog selection lost")
	}
	for _, bad := range []string{
		`{"name":"Atelier","catalog":{"publisher":"first"}}`,
		`{"name":"Atelier","publicCatalogs":[{"publisher":"first","name":"First"}]}`,
		`{"name":"Atelier","publicCatalogs":[{"publisher":"first"},{"publisher":"first"}]}`,
		`{"name":"Atelier","publicCatalogs":[{"publisher":"files"}]}`,
		`{"name":"Atelier","publicCatalogs":[{"publisher":"unknown"}]}`,
	} {
		if _, err := ParseOrganization([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, c := range []OrganizationCatalog{
		{Publisher: "first", URL: distribution.Catalogs[0].URL},
		{Publisher: "first", Key: strings.Repeat("12", 32)},
		{Publisher: "future", URL: "https://other.example/", Key: catalogKey},
		{Publisher: "files", URL: "https://other.example/", Key: catalogKey},
		{Publisher: distribution.Development.Publisher, URL: "https://other.example/", Key: catalogKey},
	} {
		if c.Validate() == nil || c.PublicKey() != nil {
			t.Errorf("replaced a preinstalled source: %s", c.Publisher)
		}
	}
	for _, address := range []string{"https://FIRST.example:443/catalog.json", distribution.Catalogs[1].URL} {
		if (OrganizationCatalog{Publisher: "other", URL: address, Key: catalogKey}).Validate() == nil {
			t.Errorf("reused address %s", address)
		}
	}
}

func TestPublicCatalogLimits(t *testing.T) {
	o := Organization{Name: "Atelier"}
	for i := range MaxCatalogs {
		o.PublicCatalogs = append(o.PublicCatalogs, OrganizationCatalog{Publisher: fmt.Sprintf("p%d", i),
			URL: fmt.Sprintf("https://c%d.example/catalog.json", i), Key: catalogKey})
	}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	o.PublicCatalogs = append(o.PublicCatalogs, OrganizationCatalog{Publisher: "extra", URL: "https://more.example/", Key: catalogKey})
	if err := o.Validate(); err == nil {
		t.Fatal("too many public catalogs")
	}
	o.PublicCatalogs = o.PublicCatalogs[:2]
	o.PublicCatalogs[1].Publisher = o.PublicCatalogs[0].Publisher
	if err := o.Validate(); err == nil {
		t.Fatal("duplicate publisher")
	}
	o.PublicCatalogs[1].Publisher = "second"
	o.PublicCatalogs[1].URL = "https://C0.example:443/catalog.json"
	if err := o.Validate(); err == nil {
		t.Fatal("duplicate address")
	}
}

func TestSameCatalogAddress(t *testing.T) {
	if !SameCatalogAddress("https://CATALOG.example:443", "https://catalog.example/") {
		t.Fatal("same HTTPS destination")
	}
	const address = "https://catalog.example/Files/list.json"
	for _, other := range []string{
		"https://catalog.example/files/list.json",
		"https://catalog.example/Files%2Flist.json",
		"https://other.example/Files/list.json",
		"https://catalog.example:444/Files/list.json",
		"http://catalog.example/Files/list.json",
		"https://user@catalog.example/Files/list.json",
		address + "?token=1", address + "#ref", "",
	} {
		if SameCatalogAddress(address, other) || SameCatalogAddress(other, address) {
			t.Errorf("same catalog at %q", other)
		}
	}
	if SameCatalogAddress("", "") || SameCatalogAddress("https://:443/", "https://:443/") {
		t.Fatal("invalid addresses compared equal")
	}
}
