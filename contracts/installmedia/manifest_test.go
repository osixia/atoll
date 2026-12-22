package installmedia

import (
	"bytes"
	"crypto/ed25519"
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
		func(m *Manifest) { m.Version = "2026.12.1" },
		func(m *Manifest) { m.UKIs["a"], m.UKIs["b"] = m.UKIs["b"], m.UKIs["a"] },
		func(m *Manifest) { m.UKIs["b"] = m.UKIs["a"] },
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
		strings.Repeat(" ", MaxManifestSize+1),
	} {
		if _, err := Decode(strings.NewReader(s)); err == nil {
			t.Errorf("accepted: %.60q", s)
		}
	}
}

func TestVerifySystemManifest(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := sample().Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(private, doc)
	got, err := Verify(bytes.NewReader(doc), bytes.NewReader(sig), public)
	if err != nil || got.Commit != sample().Commit {
		t.Fatal(got, err)
	}
	invalid := bytes.Replace(doc, []byte(`"os"`), []byte(`"extra":1,"os"`), 1)
	large := bytes.Repeat([]byte(" "), MaxManifestSize+1)
	for _, tc := range []struct {
		name     string
		doc, sig []byte
		key      ed25519.PublicKey
	}{
		{"wrong signer", doc, sig, other},
		{"missing key", doc, sig, nil},
		{"truncated signature", doc, sig[:63], public},
		{"trailing signature data", doc, append(bytes.Clone(sig), 0), public},
		{"removed newline", doc[:len(doc)-1], sig, public},
		{"changed commit", bytes.Replace(doc, []byte(sample().Commit), bytes.Repeat([]byte("0"), 64), 1), sig, public},
		{"signed unknown field", invalid, ed25519.Sign(private, invalid), public},
		{"signed oversized input", large, ed25519.Sign(private, large), public},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Verify(bytes.NewReader(tc.doc), bytes.NewReader(tc.sig), tc.key)
			if err == nil || got.Commit != "" {
				t.Fatal("unexpected manifest", got, err)
			}
		})
	}
}

// systemd-boot keeps the last value of a key: the editor stays off only if
// nothing after it turns it on again, and no menu waits for a key.
func TestLoaderConfHasNoEditor(t *testing.T) {
	settings := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(LoaderConf), "\n") {
		key, value, _ := strings.Cut(line, " ")
		settings[key] = value
	}
	if settings["editor"] != "no" || settings["timeout"] != "0" || len(settings) != 2 {
		t.Fatalf("loader.conf: %q", LoaderConf)
	}
}
