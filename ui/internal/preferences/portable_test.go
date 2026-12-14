package preferences

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestPortableReportsOnlyUnmappedIsletPreferences(t *testing.T) {
	raw := []byte(`{"environmentColors":{"work":"violet","other":"blue"},"homeOrder":{"environments":["work","other"]},"defaultIslet":"other","shown":["work"]}`)
	data, omitted, err := Portable(raw, map[string]string{"work": "islet-2"})
	if err != nil || !omitted {
		t.Fatalf("missing omission: %v", err)
	}
	var restored values
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(restored.HomeOrder.Environments, []string{"islet-2"}) ||
		len(restored.EnvironmentColors) != 1 || restored.EnvironmentColors["islet-2"] != "violet" ||
		restored.DefaultIslet != "" || len(restored.Shown) != 0 {
		t.Fatalf("unexpected restored preferences: %s", data)
	}
	if _, omitted, err := Portable(raw, map[string]string{"work": "islet-2", "other": "islet-3"}); err != nil || omitted {
		t.Fatalf("all referenced islets were imported: %v", err)
	}
}
