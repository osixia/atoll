package publicname

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestValidate(t *testing.T) {
	for _, ok := range []string{"", "Portable de Lucie", "PC-042", "Ordinateur d’Élise"} {
		if Validate(ok) != nil {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{" Portable", "Portable ", "a\nb", "a‮b", "a​b", strings.Repeat("x", Max+1), "\xff"} {
		if Validate(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHostname(t *testing.T) {
	for name, want := range map[string]string{
		"":                       "",
		"Portable de Lucie":      "portable-de-lucie",
		"Ordinateur d’Élise":     "ordinateur-d-elise",
		"  --PC_042!!  ":         "pc-042",
		"Œuvre Ça":               "oeuvre-ca",
		"日本":                     "",
		strings.Repeat("ab", 40): strings.Repeat("ab", 31) + "a",
	} {
		got := Hostname(name)
		if got != want || !ValidHostname(got) {
			t.Errorf("Hostname(%q) = %q, want %q", name, got, want)
		}
	}
	for _, bad := range []string{"-a", "a-", "A", "a.b", "a b", strings.Repeat("a", 64)} {
		if ValidHostname(bad) {
			t.Errorf("%q valid", bad)
		}
	}
}

func TestBluetooth(t *testing.T) {
	if Bluetooth("") != Neutral || Bluetooth("PC-042") != "PC-042" {
		t.Fatal("Bluetooth name")
	}
	long := strings.Repeat("😀", Max)
	if b := Bluetooth(long); len(b) > maxBluetooth || !utf8.ValidString(b) {
		t.Fatalf("long name: %d bytes", len(b))
	}
}
