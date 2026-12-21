package catalogs

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestPersonalCatalogTokenRestoredOnlyForSameServerAndPublisher(t *testing.T) {
	const url = "https://example.org/catalog.json"
	pin, key := strings.Repeat("a", 64), bytes.Repeat([]byte{1}, 32)
	shared := t.TempDir()
	first := &Catalogs{State: shared, Tokens: t.TempDir()}
	other := &Catalogs{State: shared, Tokens: t.TempDir()}
	if err := first.SetPinnedToken(url, pin, key, "deploy:first"); err != nil {
		t.Fatal(err)
	}
	if other.PinnedToken(url, pin, key) != "" {
		t.Fatal("shared catalog exposed another person's access")
	}
	if err := first.SetPinnedToken(url, pin, key, "deploy:replacement"); err != nil {
		t.Fatal(err)
	}
	file, err := os.Stat(first.tokensPath())
	if err != nil || file.Mode().Perm() != 0600 {
		t.Fatalf("private token file: %v, %v", file, err)
	}
	reopened := &Catalogs{State: shared, Tokens: first.Tokens}
	if reopened.PinnedToken(url, pin, key) != "deploy:replacement" {
		t.Fatal("replacement lost on reopening")
	}
	if reopened.PinnedToken(url, strings.Repeat("b", 64), key) != "" ||
		reopened.PinnedToken(url, pin, bytes.Repeat([]byte{2}, 32)) != "" ||
		reopened.PinnedToken(url, "", key) != "" {
		t.Fatal("access reused for another identity")
	}
	if err := reopened.ForgetToken(url); err != nil || first.PinnedToken(url, pin, key) != "" {
		t.Fatalf("access not removed: %v", err)
	}
}
