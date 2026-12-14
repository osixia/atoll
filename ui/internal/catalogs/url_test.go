package catalogs

import "testing"

// The person types the host of a catalog, as for a registry of Docker; a
// whole address stays; plain HTTP is refused.
func TestCatalogURL(t *testing.T) {
	for typed, want := range map[string]string{
		"islets.atoll.osixia.net":         "https://islets.atoll.osixia.net/v1/catalog.json",
		" https://islets.exemple.fr/ ":    "https://islets.exemple.fr/v1/catalog.json",
		"exemple.fr/atoll":                "https://exemple.fr/atoll/v1/catalog.json",
		"HTTPS://Exemple.fr/catalog.json": "https://Exemple.fr/catalog.json",
		"gitlab.osixia.net/api/v4/projects/7/packages/generic/catalog/current/catalog.json": "https://gitlab.osixia.net/api/v4/projects/7/packages/generic/catalog/current/catalog.json",
	} {
		if got, err := CatalogURL(typed); err != nil || got != want {
			t.Errorf("%q: %q, %v", typed, got, err)
		}
	}
	for _, bad := range []string{"", "http://exemple.fr", "HTTP://exemple.fr/catalog.json", "https://", "https://exemple.fr:8443"} {
		if got, err := CatalogURL(bad); err == nil {
			t.Errorf("%q accepted: %q", bad, got)
		}
	}
}
