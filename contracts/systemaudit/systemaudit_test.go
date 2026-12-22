package systemaudit

import (
	"slices"
	"strings"
	"testing"
)

// Every rule names one of Keys, every key has a rule, and the rules end
// with the audit turned on, never locked (-e 2): the option is turned off
// without a restart.
func TestRules(t *testing.T) {
	used := map[string]bool{}
	lines := strings.Split(strings.TrimSuffix(Rules, "\n"), "\n")
	if lines[0] != "-D" || lines[len(lines)-1] != "-e 1" {
		t.Fatalf("first %q, last %q", lines[0], lines[len(lines)-1])
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "-w ") && !strings.HasPrefix(line, "-a always,exit ") {
			continue
		}
		fields := strings.Fields(line)
		i := slices.Index(fields, "-k")
		if i < 0 || i != len(fields)-2 || !slices.Contains(Keys, fields[i+1]) {
			t.Fatalf("rule without a known key: %q", line)
		}
		used[fields[i+1]] = true
		// A watch reads its files only for the keys of the disks.
		if strings.HasPrefix(line, "-w ") && fields[3] != "wa" && fields[len(fields)-1] != KeyDiskKeys {
			t.Fatalf("%q", line)
		}
	}
	for _, k := range Keys {
		if !used[k] {
			t.Fatalf("key %q without a rule", k)
		}
	}
	// /etc last of the watches: a watched file names its own key.
	if strings.Index(Rules, "-w /etc -p wa") < strings.LastIndex(Rules, "-w /etc/") {
		t.Fatal("/etc before a file of its own")
	}
	if strings.Contains(Rules, "-e 2") || !strings.HasSuffix(OffRules, "-e 0\n") || !strings.Contains(OffRules, "-a never,task\n") {
		t.Fatal("rules locked, or not turned off")
	}
}
