package regional

import (
	"testing"
	"time"
)

func TestValidKeyboard(t *testing.T) {
	for _, c := range []struct {
		layout, variant string
		want            bool
	}{
		{"fr", "", true}, {"fr", "bepo", true}, {"fr", "latin9", true}, {"ch", "fr", true}, {"us", "intl", true}, {"fr", "bepo_afnor", true},
		{"", "", false}, {"FR", "", false}, {"fr", "Bepo", false}, {"fr'", "", false}, {"fr", "a b", false}, {"fr,us", "", false},
		{"fr", "-x", false}, {"fr", "x)]", false}, {"abcdefghijklmnopq", "", false},
	} {
		if got := ValidKeyboard(c.layout, c.variant); got != c.want {
			t.Errorf("%q %q: %v", c.layout, c.variant, got)
		}
	}
}

func TestValidTimeZone(t *testing.T) {
	for name, want := range map[string]bool{
		"Europe/Paris": true, "UTC": true, "America/Argentina/Buenos_Aires": true, "Etc/GMT+1": true, "America/Port-au-Prince": true,
		"": false, "/etc/passwd": false, "Europe/../../etc": false, "Europe/": false, "Europe//Paris": false, "Europe/Paris ": false,
		"a/b/c/d": false, "Europe\\Paris": false, "-x": false,
	} {
		if got := ValidTimeZone(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}

func TestValidTime(t *testing.T) {
	now := time.Date(2026, 11, 19, 23, 0, 0, 0, time.UTC).UnixMilli()
	for ms, want := range map[int64]bool{now: true, 0: false, -1: false, MinTime.UnixMilli() - 1: false, MaxTime.UnixMilli(): false} {
		if ValidTime(ms) != want {
			t.Errorf("%d: %v", ms, !want)
		}
	}
}
