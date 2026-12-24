package statecopy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCopy(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "persons.json"), "people")
	write(t, filepath.Join(dir, "policy/people/p1.json"), "rules")
	write(t, filepath.Join(dir, "seal.key"), "secret")
	write(t, filepath.Join(dir, ".persons-1"), "cut")
	write(t, filepath.Join(dir, ".state-check-1/persons.json"), "scratch")
	files, err := Collect(dir, func(name string) bool { return name != "seal.key" })
	if err != nil || len(files) != 2 {
		t.Fatal(files, err)
	}
	path := filepath.Join(dir, "state-before")
	if _, err := Read(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	// One takes the place of another.
	for _, to := range []string{"1.1", "2.0"} {
		if err := Write(path, Copy{From: "1.0", To: to, Files: files}); err != nil {
			t.Fatal(err)
		}
	}
	c, err := Read(path)
	if err != nil || c.From != "1.0" || c.To != "2.0" || len(c.Files) != 2 || string(c.Files["policy/people/p1.json"]) != "rules" {
		t.Fatal(c, err)
	}
	for _, name := range []string{path, filepath.Join(path, "files/policy"), filepath.Join(path, "files/persons.json")} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s open to others: %v", name, err)
		}
	}
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

// The format is read by versions already installed: it does not change.
func TestFormatStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state-before")
	write(t, filepath.Join(path, "files/policy/computer.json"), "{}")
	write(t, filepath.Join(path, "manifest.json"), `{"format":1,"from":"1.0","to":"2.0","files":{"policy/computer.json":{"size":2,"sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}}`)
	if c, err := Read(path); err != nil || !bytes.Equal(c.Files["policy/computer.json"], []byte("{}")) {
		t.Fatal(c, err)
	}
}

func TestCopyRefused(t *testing.T) {
	good := Copy{From: "1.0", To: "2.0", Files: map[string][]byte{"persons.json": []byte("people")}}
	for name, spoil := range map[string]func(t *testing.T, path string){
		"changed file":  func(t *testing.T, path string) { write(t, filepath.Join(path, "files/persons.json"), "peOple") },
		"longer file":   func(t *testing.T, path string) { write(t, filepath.Join(path, "files/persons.json"), "people+") },
		"missing file":  func(t *testing.T, path string) { os.Remove(filepath.Join(path, "files/persons.json")) },
		"no manifest":   func(t *testing.T, path string) { os.Remove(filepath.Join(path, "manifest.json")) },
		"other format":  func(t *testing.T, path string) { edit(t, path, `"format":1`, `"format":2`) },
		"unknown field": func(t *testing.T, path string) { edit(t, path, `"format":1`, `"format":1,"more":1`) },
		"path outside":  func(t *testing.T, path string) { edit(t, path, `"persons.json"`, `"../persons.json"`) },
		"same version":  func(t *testing.T, path string) { edit(t, path, `"to":"2.0"`, `"to":"1.0"`) },
		"file is a link": func(t *testing.T, path string) {
			file := filepath.Join(path, "files/persons.json")
			write(t, filepath.Join(path, "else"), "people")
			os.Remove(file)
			if err := os.Symlink("../else", file); err != nil {
				t.Fatal(err)
			}
		},
	} {
		path := filepath.Join(t.TempDir(), "state-before")
		if err := Write(path, good); err != nil {
			t.Fatal(err)
		}
		spoil(t, path)
		if _, err := Read(path); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func edit(t *testing.T, path, old, next string) {
	t.Helper()
	file := filepath.Join(path, "manifest.json")
	data, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(data), old) {
		t.Fatal(string(data), err)
	}
	write(t, file, strings.Replace(string(data), old, next, 1))
}

// A copy too large leaves the one there, and nothing half written.
func TestBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state-before")
	if err := Write(path, Copy{From: "1.0", To: "2.0"}); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, Copy{From: "2.0", To: "3.0", Files: map[string][]byte{"big": make([]byte, MaxFile+1)}}); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if c, err := Read(path); err != nil || c.To != "2.0" {
		t.Fatal(c, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal(entries)
	}
	write(t, filepath.Join(dir, "persons.json"), "")
	if err := os.Truncate(filepath.Join(dir, "persons.json"), MaxFile+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(dir, func(name string) bool { return name == "persons.json" }); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}

func TestVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state-version")
	if _, err := ReadVersion(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := WriteVersion(path, "2026.12.1"); err != nil {
		t.Fatal(err)
	}
	if v, err := ReadVersion(path); err != nil || v != "2026.12.1" {
		t.Fatal(v, err)
	}
	for _, bad := range []string{"", "1.0", "../1\n", "1.0\n2.0\n"} {
		write(t, path, bad)
		if _, err := ReadVersion(path); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q accepted", bad)
		}
	}
}
