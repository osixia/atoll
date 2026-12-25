package main

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every AppArmor profile a package installs is loaded by dh_apparmor at the
// installation of that package (debian/rules): otherwise its service, whose
// unit ignores a missing profile, runs unconfined until the next start.
func TestPackagedProfilesLoaded(t *testing.T) {
	rules, err := os.ReadFile("../../../debian/rules")
	if err != nil {
		t.Fatal(err)
	}
	// Those named one by one, then those of a loop.
	var loaded []string
	for _, m := range regexp.MustCompile(`(?m)^\tdh_apparmor --profile-name=(\S+) -p(\S+)$`).FindAllStringSubmatch(string(rules), -1) {
		loaded = append(loaded, m[2]+" "+m[1])
	}
	for _, m := range regexp.MustCompile(`(?m)^\tfor p in ([^;]+); do dh_apparmor --profile-name=(\S+)\$\$p -p(\S+) `).FindAllStringSubmatch(string(rules), -1) {
		for _, p := range strings.Fields(m[1]) {
			loaded = append(loaded, m[3]+" "+m[2]+p)
		}
	}
	lists, err := filepath.Glob("../../../debian/*.install")
	if err != nil {
		t.Fatal(err)
	}
	var installed []string
	for _, list := range lists {
		b, err := os.ReadFile(list)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(b)) {
			if f := strings.Fields(line); len(f) == 2 && strings.Trim(f[1], "/") == "etc/apparmor.d" {
				installed = append(installed, strings.TrimSuffix(filepath.Base(list), ".install")+" "+path.Base(f[0]))
			}
		}
	}
	if len(installed) == 0 {
		t.Fatal("no profile found in debian/*.install")
	}
	slices.Sort(loaded)
	slices.Sort(installed)
	if !slices.Equal(loaded, installed) {
		t.Fatalf("loaded:\n%s\ninstalled:\n%s", strings.Join(loaded, "\n"), strings.Join(installed, "\n"))
	}
}
