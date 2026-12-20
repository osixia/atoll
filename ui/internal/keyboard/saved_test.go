package keyboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWellFormed(t *testing.T) {
	for layout, want := range map[string]bool{
		"fr": true, "fr+bepo": true, "us+intl": true, "ch+fr": true,
		"": false, "FR": false, "fr+": false, "fr\nXKB_DEFAULT_OPTIONS=x": false, "f": false, "fr+a b": false, "fr+bepo+x": false,
	} {
		if wellFormed(layout) != want {
			t.Errorf("%q: %v", layout, !want)
		}
	}
}

func TestSavedChoiceIsReadStrictly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll", "keyboard.json")
	if _, ok := readSaved(path); ok {
		t.Fatal("choice without file")
	}
	want := Settings{Layout: "fr+bepo", Repeat: true, Delay: 500, Rate: 30}
	if err := writeSaved(path, want); err != nil {
		t.Fatal(err)
	}
	if got, ok := readSaved(path); !ok || got != want {
		t.Fatal(got, ok)
	}
	for _, bad := range []string{
		`{"layout":"fr","repeat":true,"delay":500,"rate":30,"other":1}`,
		`{"layout":"fr\nX=1","repeat":true,"delay":500,"rate":30}`,
		`{"layout":"fr","repeat":true,"delay":5,"rate":30}`,
		`{"layout":"fr","repeat":true,"delay":500,"rate":30} {}`,
		`{"layout":"fr","delay":500,"rate":30,"repeat":true,"x":"` + strings.Repeat("a", maxSaved) + `"}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok := readSaved(path); ok {
			t.Errorf("%.60s accepted: %+v", bad, got)
		}
	}
}

func TestStartAppliesTheChoiceKept(t *testing.T) {
	m := &memory{settings: Defaults}
	s := &Service{backend: m, light: memoryLight{m}}
	s.state = s.load()
	want := Settings{Layout: "us+intl", Repeat: false, Delay: 300, Rate: 25}
	s.restore(want, true)
	if m.settings != want || s.Current().Settings != want {
		t.Fatal(m.settings, s.Current().Settings)
	}
}

// On our ISO, the choice goes to the computer, never to the file of the
// person, whose folder is forgotten at each start.
func TestKeptByTheComputer(t *testing.T) {
	m := &memory{settings: Defaults}
	path := filepath.Join(t.TempDir(), "keyboard.json")
	s := &Service{backend: m, light: memoryLight{m}, saved: path}
	s.state = s.load()
	var given []Settings
	kept := Settings{Layout: "be", Repeat: true, Delay: 400, Rate: 30}
	s.KeepWith(&kept, func(next Settings) error { given = append(given, next); return nil })
	if m.settings != kept {
		t.Fatal(m.settings)
	}
	next := Settings{Layout: "fr", Repeat: true, Delay: 400, Rate: 30}
	if err := s.Set(next); err != nil || len(given) != 1 || given[0] != next {
		t.Fatal(err, given)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("kept in the folder of the person", err)
	}
}

func TestLayoutBeforeLabwc(t *testing.T) {
	dir := t.TempDir()
	env, saved := filepath.Join(dir, "environment"), filepath.Join(dir, "keyboard.json")
	const options = "XKB_DEFAULT_OPTIONS=srvrkeys:none\n"
	if err := os.WriteFile(env, []byte(options), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want string, system func() (string, bool)) {
		t.Helper()
		if err := prepareLayout(env, saved, system); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(env)
		if err != nil || string(data) != options+renderEnv(Settings{Layout: want})+"\n" {
			t.Fatalf("%s: %v", data, err)
		}
	}
	check("fr+latin9", func() (string, bool) { return "fr+latin9", true })
	s := Defaults
	s.Layout = "be"
	if err := writeSaved(saved, s); err != nil {
		t.Fatal(err)
	}
	check("be", func() (string, bool) { return "fr", true })
	check("be", nil)
}
