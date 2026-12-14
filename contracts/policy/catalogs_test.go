package policy

import (
	"fmt"
	"strings"
	"testing"
)

const catalogKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const privateCatalogs = `{"catalogs":{"atelier":{"url":"https://islets.atelier.example/v1/catalog.json","name":"Atelier","key":"` + catalogKey + `"}}}`

// A private catalog of the policy: checked strictly, without any token,
// which osixia-atoll-agent keeps in the space of the person.
func TestPrivateCatalogs(t *testing.T) {
	p, err := Parse([]byte(privateCatalogs))
	if err != nil {
		t.Fatal(err)
	}
	if c := p.Catalogs["atelier"]; len(c.PublicKey()) != 32 || !p.GivesCatalog(c.URL) || p.GivesCatalog("https://autre.example/") {
		t.Fatalf("catalog: %+v", c)
	}
	entry := func(publisher, url, name, key string) string {
		return fmt.Sprintf(`{"catalogs":{%q:{"url":%q,"name":%q,"key":%q}}}`, publisher, url, name, key)
	}
	const u = "https://islets.atelier.example/v1/catalog.json"
	for _, bad := range []string{
		entry("Atelier", u, "Atelier", catalogKey),
		entry("osixia", u, "Atelier", catalogKey),
		entry("osixia-dev", u, "Atelier", catalogKey),
		entry("atelier", "http://islets.atelier.example/", "Atelier", catalogKey),
		entry("atelier", "https://islets.atelier.example:8443/", "Atelier", catalogKey),
		entry("atelier", "https://u:p@islets.atelier.example/", "Atelier", catalogKey),
		entry("atelier", u, "", catalogKey),
		entry("atelier", u, "A\nB", catalogKey),
		entry("atelier", u, strings.Repeat("a", 65), catalogKey),
		entry("atelier", u, "Atelier", catalogKey[:62]),
		`{"catalogs":{"a":{"url":"` + u + `","name":"A","key":"` + catalogKey + `"},"b":{"url":"` + u + `","name":"B","key":"` + catalogKey + `"}}}`,
		`{"catalogs":{"atelier":{"url":"` + u + `","name":"A","key":"` + catalogKey + `","publisher":"atelier"}}}`,
		// Never a token in the policy.
		`{"catalogs":{"atelier":{"url":"` + u + `","name":"A","key":"` + catalogKey + `","token":"deploy:s3cret"}}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	many := map[string]PrivateCatalog{}
	for i := range MaxCatalogs + 1 {
		many[fmt.Sprintf("p%d", i)] = PrivateCatalog{URL: fmt.Sprintf("https://c%d.example/", i), Name: "C", Key: catalogKey}
	}
	if err := (Policy{Catalogs: many}).Validate(); err == nil {
		t.Fatal("more than MaxCatalogs accepted")
	}
}

// A token opens a private catalog in HTTP Basic: one line, without space.
func TestValidCatalogToken(t *testing.T) {
	for _, good := range []string{"deploy:s3cret", "jeton"} {
		if !ValidCatalogToken(good) {
			t.Errorf("refused: %q", good)
		}
	}
	for _, bad := range []string{"", "un jeton", "jetoné", ":jeton", strings.Repeat("x", 513)} {
		if ValidCatalogToken(bad) {
			t.Errorf("accepted: %q", bad)
		}
	}
}
