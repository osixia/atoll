package ownchoices

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/personprefs"
)

func space(t *testing.T, preferences string) string {
	t.Helper()
	dir := t.TempDir()
	if preferences != "" {
		if err := os.WriteFile(filepath.Join(dir, personprefs.File), []byte(preferences), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func read(t *testing.T, dir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, personprefs.File))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

const preferences = `{"chosen":["batteryPercentage","screenReaderSpeed","keyboardLayout","homeCards"],"batteryPercentage":true,"voiceSpeed":150,"homeCards":"sober","airplane":{"on":false},"homeOrder":{"archipelagos":["2","1"],"environments":["a"]},"environmentColors":{"a":"#112233"}}`

// The choices of the settings locked for everyone go, with their marks and
// their values; the other settings stay.
func TestPreferencesCleared(t *testing.T) {
	dir := space(t, preferences)
	cleared, err := Preferences(dir, os.Getuid(), []string{"batteryPercentage", "keyboardLayout", "screenReaderSpeed", "homeGroupOrder", "camera"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"batteryPercentage", "homeGroupOrder", "keyboardLayout", "screenReaderSpeed"}; !slices.Equal(cleared, want) {
		t.Fatalf("cleared %v", cleared)
	}
	doc := read(t, dir)
	if !reflect.DeepEqual(doc["chosen"], []any{"homeCards"}) || doc["homeCards"] != "sober" {
		t.Fatalf("other choices touched %v", doc)
	}
	if _, ok := doc["batteryPercentage"]; ok {
		t.Fatal("value kept")
	}
	if _, ok := doc["voiceSpeed"]; ok {
		t.Fatal("speed kept")
	}
	order := doc["homeOrder"].(map[string]any)
	if !reflect.DeepEqual(order["archipelagos"], []any{}) || !reflect.DeepEqual(order["environments"], []any{"a"}) {
		t.Fatalf("home order %v", order)
	}
	if doc["environmentColors"] == nil || doc["airplane"] == nil {
		t.Fatalf("other preferences lost %v", doc)
	}
	info, err := os.Stat(filepath.Join(dir, personprefs.File))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
	// Again: nothing left, the file unchanged.
	before, _ := os.ReadFile(filepath.Join(dir, personprefs.File))
	if cleared, err := Preferences(dir, os.Getuid(), []string{"batteryPercentage"}); err != nil || cleared != nil {
		t.Fatalf("again %v %v", cleared, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, personprefs.File))
	if string(before) != string(after) {
		t.Fatal("rewritten for nothing")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("left over %v", entries)
	}
}

// A person without choices, or a file the interface would not read either,
// has nothing to clear.
func TestPreferencesNone(t *testing.T) {
	for _, p := range []string{"", "{}", "not json", `{"chosen":["homeCards"],"homeCards":"sober"}`} {
		dir := space(t, p)
		cleared, err := Preferences(dir, os.Getuid(), []string{"batteryPercentage"})
		if err != nil || cleared != nil {
			t.Fatalf("%q: %v %v", p, cleared, err)
		}
		if p != "" {
			if data, _ := os.ReadFile(filepath.Join(dir, personprefs.File)); string(data) != p {
				t.Fatalf("%q rewritten: %s", p, data)
			}
		}
	}
}

// Neither a link, a file of another account nor a space reached by a link
// is followed.
func TestPreferencesRefused(t *testing.T) {
	dir := space(t, "")
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(preferences), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, personprefs.File)); err != nil {
		t.Fatal(err)
	}
	if _, err := Preferences(dir, os.Getuid(), []string{"batteryPercentage"}); err == nil {
		t.Fatal("link followed")
	}
	linked := filepath.Join(t.TempDir(), "space")
	if err := os.Symlink(space(t, preferences), linked); err != nil {
		t.Fatal(err)
	}
	if _, err := Preferences(linked, os.Getuid(), []string{"batteryPercentage"}); err == nil {
		t.Fatal("space by a link")
	}
	if _, err := Preferences(space(t, preferences), os.Getuid()+1, []string{"batteryPercentage"}); err == nil {
		t.Fatal("of another account")
	}
	hard := space(t, "")
	if err := os.Link(target, filepath.Join(hard, personprefs.File)); err != nil {
		t.Fatal(err)
	}
	if _, err := Preferences(hard, os.Getuid(), []string{"batteryPercentage"}); err == nil {
		t.Fatal("file with other names")
	}
	if data, _ := os.ReadFile(target); string(data) != preferences {
		t.Fatal("target changed")
	}
}

// The automatic backups of the islets, one choice for both parts: locked
// for everyone on either part, the choice of every islet goes whole; the
// other settings stay.
func TestPreferencesBackupsCleared(t *testing.T) {
	const backups = `{"chosen":["homeCards"],"homeCards":"sober","environmentBackups":{"a":{"enabled":false,"keep":3},"b":{"enabled":true,"keep":12}},"environmentColors":{"a":"#112233"}}`
	for _, key := range []string{"automaticBackups", "automaticBackupsKept"} {
		dir := space(t, backups)
		cleared, err := Preferences(dir, os.Getuid(), []string{key})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cleared, []string{key}) {
			t.Fatalf("%s: cleared %v", key, cleared)
		}
		doc := read(t, dir)
		if _, ok := doc["environmentBackups"]; ok {
			t.Fatalf("%s: backups kept %v", key, doc)
		}
		if !reflect.DeepEqual(doc["chosen"], []any{"homeCards"}) || doc["homeCards"] != "sober" || !reflect.DeepEqual(doc["environmentColors"], map[string]any{"a": "#112233"}) {
			t.Fatalf("%s: other choices touched %v", key, doc)
		}
	}
}
