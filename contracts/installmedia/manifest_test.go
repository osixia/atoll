package installmedia

import (
	"bytes"
	"strings"
	"testing"
)

func sample() Manifest {
	h := strings.Repeat("ab", 32)
	return Manifest{Version: "2026.12.0", OS: "osixia-atoll", Ref: "osixia-atoll/forky/x86_64", Commit: h,
		UKIs: map[string]UKI{"a": {Name: "osixia-atoll-2026.12.0-a.efi", SHA256: h}, "b": {Name: "osixia-atoll-2026.12.0-b.efi", SHA256: h}}}
}

func TestRoundTrip(t *testing.T) {
	b, err := sample().Encode()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(bytes.NewReader(b))
	if err != nil || m.Commit != sample().Commit || m.UKIs["b"].Name != "osixia-atoll-2026.12.0-b.efi" {
		t.Fatal(m, err)
	}
}

func TestRefused(t *testing.T) {
	bad := []func(*Manifest){
		func(m *Manifest) { m.Version = "../x" },
		func(m *Manifest) { m.Ref = "a/../b" },
		func(m *Manifest) { m.Commit = "ABC" },
		func(m *Manifest) { delete(m.UKIs, "b") },
		func(m *Manifest) { m.UKIs["a"] = UKI{Name: "../evil.efi", SHA256: m.Commit} },
		func(m *Manifest) { m.UKIs["c"] = m.UKIs["a"] },
	}
	for i, f := range bad {
		m := sample()
		m.UKIs = map[string]UKI{"a": m.UKIs["a"], "b": m.UKIs["b"]}
		f(&m)
		if err := m.Validate(); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	b, _ := sample().Encode()
	for _, s := range []string{
		strings.Replace(string(b), `"os"`, `"extra": 1, "os"`, 1),
		string(b) + "{}",
		strings.Repeat(" ", maxSize+1),
	} {
		if _, err := Decode(strings.NewReader(s)); err == nil {
			t.Errorf("accepted: %.60q", s)
		}
	}
}
