package weburl

import (
	"strings"
	"testing"
)

func TestWebAddresses(t *testing.T) {
	for _, s := range []string{"https://example.org", "http://localhost:8080/a?x=1&y=2#part", "https://[::1]:443/", "https://xn--bcher-kva.example/été?q=un%20mot", "https://example.org/$(touch%20oops)"} {
		if err := Check([]byte(s)); err != nil {
			t.Errorf("refused %q", s)
		}
	}
}

func TestRefusesTextCommandsAndAmbiguousAddresses(t *testing.T) {
	for _, s := range []string{"", "https://", " https://example.org", "https://example.org ", "lien https://example.org", "https://one.example\nhttps://two.example", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.org", "--help", "HTTPS://example.org", "https://user:pass@example.org", "https://example.org\\@evil.example", "https://example.org/%0aOops", "https://example.org/%00", "https://example.org/%5C", "https://example.org/%ff", "https://example.org/%E2%80%AE", "https://example.org/\u202eexe", "https://example.org:0", "https://example.org:65536", "https://example.org:", "https://example.org:bad", "https://[oops]/", "https://-bad.example", "https://example..org", "https://éxample.org", "https://example.org/" + strings.Repeat("a", MaxBytes)} {
		if Check([]byte(s)) == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func FuzzCheck(f *testing.F) {
	for _, seed := range []string{"https://example.org/a?x=1", "file:///a", "https://example.org/%00"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _ = Check(b) })
}
