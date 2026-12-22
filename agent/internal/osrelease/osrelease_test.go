package osrelease

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		want       Release
		fails      bool
	}{
		{name: "debian", file: "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nVERSION=\"13 (trixie)\"\nVERSION_CODENAME=trixie\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n",
			want: Release{ID: "debian", Codename: "trixie", Version: "13"}},
		{name: "testing without version", file: "ID=debian\nVERSION_CODENAME=forky\n", want: Release{ID: "debian", Codename: "forky"}},
		{name: "single quotes, comments", file: "# a comment\n\nID='ubuntu'\nVERSION_ID='26.04'\n", want: Release{ID: "ubuntu", Version: "26.04"}},
		{name: "no ID", file: "VERSION_CODENAME=trixie\n", fails: true},
		{name: "no release", file: "ID=debian\nNAME=Debian\n", fails: true},
		{name: "empty", file: "", fails: true},
		{name: "uppercase", file: "ID=Debian\nVERSION_ID=13\n", fails: true},
		{name: "space", file: "ID=\"debian linux\"\nVERSION_ID=13\n", fails: true},
		{name: "unmatched quote", file: "ID=\"debian\nVERSION_ID=13\n", fails: true},
		{name: "escape", file: "ID=\"deb\\\"ian\"\nVERSION_ID=13\n", fails: true},
		{name: "twice", file: "ID=debian\nID=ubuntu\nVERSION_ID=13\n", fails: true},
		{name: "no equal", file: "ID\nVERSION_ID=13\n", fails: true},
		{name: "value too long", file: "ID=" + strings.Repeat("a", 65) + "\nVERSION_ID=13\n", fails: true},
		{name: "file too long", file: "ID=debian\nVERSION_ID=13\n" + strings.Repeat("#", maxSize), fails: true},
		{name: "control character", file: "ID=debian\x00\nVERSION_ID=13\n", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(strings.NewReader(tc.file))
			if tc.fails {
				if err == nil {
					t.Fatalf("Parse = %+v, want an error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Parse = %+v, %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func TestParseDeclared(t *testing.T) {
	got, err := ParseDeclared("debian:trixie,ubuntu:26.04")
	if err != nil || len(got) != 2 || got[0] != (Entry{"debian", "trixie"}) || got[1] != (Entry{"ubuntu", "26.04"}) {
		t.Fatalf("ParseDeclared = %+v, %v", got, err)
	}
	if got, err := ParseDeclared(""); got != nil || err != nil {
		t.Fatalf("ParseDeclared empty = %+v, %v", got, err)
	}
	for _, bad := range []string{"debian", "debian:", ":trixie", "debian:trixie,", "Debian:trixie", "debian:trixie ubuntu:noble"} {
		if _, err := ParseDeclared(bad); err == nil {
			t.Errorf("ParseDeclared(%q) accepted", bad)
		}
	}
}

func TestDeclares(t *testing.T) {
	entries := []Entry{{"debian", "trixie"}, {"ubuntu", "26.04"}}
	for _, tc := range []struct {
		rel  Release
		want bool
	}{
		{Release{ID: "debian", Codename: "trixie", Version: "13"}, true},
		{Release{ID: "debian", Codename: "forky"}, false},
		{Release{ID: "ubuntu", Codename: "resolute", Version: "26.04"}, true},
		{Release{ID: "ubuntu", Version: "26.10"}, false},
		// A derivative is not its parent.
		{Release{ID: "linuxmint", Codename: "trixie"}, false},
	} {
		if got := Declares(entries, tc.rel); got != tc.want {
			t.Errorf("Declares(%+v) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	trixie := write("trixie", "ID=debian\nVERSION_CODENAME=trixie\nVERSION_ID=13\n")
	forky := write("forky", "ID=debian\nVERSION_CODENAME=forky\n")
	broken := write("broken", "ID=\"\n")
	for _, tc := range []struct {
		name, declaration, path string
		want                    bool
	}{
		{"no declaration", "", forky, false},
		{"no declaration, no file", "", filepath.Join(dir, "missing"), false},
		{"declared", "debian:trixie", trixie, false},
		{"undeclared", "debian:trixie", forky, true},
		{"declared among several", "debian:trixie,debian:forky", forky, false},
		{"unreadable", "debian:trixie", filepath.Join(dir, "missing"), true},
		{"malformed", "debian:trixie", broken, true},
		{"not a file", "debian:trixie", dir, true},
		{"bad declaration", "trixie", trixie, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _, _ := check(tc.declaration, tc.path); got != tc.want {
				t.Fatalf("check = %v, want %v", got, tc.want)
			}
		})
	}
	// This build, as tests run it, declares nothing.
	if got, _, err := Check(forky); got || err != nil {
		t.Fatalf("Check without declaration = %v, %v", got, err)
	}
}
