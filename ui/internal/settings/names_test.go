package settings

import "testing"

func TestDisplayName(t *testing.T) {
	for name, want := range map[string]string{
		"Maison":               "Maison",
		"Café de la Gare":      "Café de la Gare",
		"家のWi-Fi":              "家のWi-Fi",
		"  Mai son  ":          "Mai son",
		"Ligne1\nMot de passe": "Ligne1 Mot de passe",
		"Mai​son":              "Maison",
		"Mai­son":              "Maison",
		"‮tsil":                "tsil",
		"Mai⁦son⁩":             "Maison",
		"Mai\x00son\x7f":       "Maison",
		"ㅤ⠀​":                  "",
		"\xff\xfe":             "?",
		"":                     "",
		"Clé️":                 "Clé",
	} {
		fallback := ""
		if got := DisplayName(name, fallback); got != want {
			t.Errorf("%q: %q, not %q", name, got, want)
		}
	}
	if got := DisplayName("​", "Réseau sans nom"); got != "Réseau sans nom" {
		t.Error(got)
	}
	long := DisplayName(string(make([]rune, 0))+"0123456789012345678901234567890123456789012345678901234567890123456789", "")
	if len([]rune(long)) != maxName || long[len(long)-len("…"):] != "…" {
		t.Error(long)
	}
}

func TestMarkLookalikes(t *testing.T) {
	networks := []Network{
		{ID: "a", Name: "Maison", Saved: true},
		{ID: "b", Name: "Maison"},
		{ID: "c", Name: "Gare"},
		{ID: "d", Name: "Bureau"},
		{ID: "e", Name: "Hôtel"},
		{ID: "f", Name: "Hôtel"},
	}
	MarkLookalikes(networks, []SavedNetwork{{ID: "a", Name: "Maison"}, {ID: "z", Name: "Bureau"}})
	for i, want := range []string{"Maison", "Maison (autre réseau)", "Gare", "Bureau (autre réseau)", "Hôtel (autre réseau)", "Hôtel (autre réseau)"} {
		if networks[i].Name != want {
			t.Errorf("%d: %q, not %q", i, networks[i].Name, want)
		}
	}
}
