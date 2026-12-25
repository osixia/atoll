package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// A file nobody trusted signed, then the same disk signed by its publisher:
// the image kept takes the manifest verified, without which the islet of the
// publisher is never made over it (defineManagedCatalogueIslet). Never the
// reverse, nor under an islet without publisher (ARCHITECTURE.md 12.7).
func TestSignedManifestReplacesUnsigned(t *testing.T) {
	s, _, _ := testIslets(t, true)
	s.images, s.session = filepath.Join(t.TempDir(), "images"), os.Getuid()
	space := t.TempDir()
	s.privateSpace = func(string) (string, error) { return space, nil }
	private := personalImages(space)
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	_, unknown, _ := ed25519.GenerateKey(nil)
	keep := func(manifest, signature []byte, path string) string {
		t.Helper()
		for range 500 {
			state, err := s.keepImage(&agentv1.Request{IsletManifest: manifest, IsletSignature: signature, IsletDiskPath: path})
			if err != nil {
				return err.Error()
			}
			if state.Finished {
				return state.Error
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("copy never finished")
		return ""
	}
	verified := func(dir, print string) bool {
		t.Helper()
		manifest, err := isletimages.ReadMetadata(dir, print, "manifest.json", isletfile.MaxManifest)
		if err != nil {
			t.Fatal(err)
		}
		signature, _ := isletimages.ReadMetadata(dir, print, "manifest.sig", 4096)
		_, ok, err := isletfile.VerifyManifest(manifest, signature, s.keys())
		return err == nil && ok
	}
	named := func(name string) func(map[string]any) {
		return func(m map[string]any) {
			m["name"], m["publisher"] = name, map[string]any{"id": "osixia", "islet": "debian"}
		}
	}

	for _, first := range []string{"no signature", "a key not trusted"} {
		unsigned, path, print := imageFile(t, first, nil)
		var before []byte
		if first != "no signature" {
			before = isletfile.Sign(unsigned, unknown)
		}
		if e := keep(unsigned, before, path); e != "" || verified(private, print) {
			t.Fatalf("%s: %q", first, e)
		}
		signed, _, _ := imageFile(t, first, named("Debian"))
		if e := keep(signed, isletfile.Sign(signed, key), path); e != "" || !verified(private, print) {
			t.Fatalf("%s, then signed: %q, verified %v", first, e, verified(private, print))
		}
		// The unsigned file again: the verified manifest stays.
		if e := keep(unsigned, before, path); e != "" || !verified(private, print) {
			t.Fatalf("%s, again unsigned: %q", first, e)
		}
		if left, _ := os.ReadDir(filepath.Join(private, print)); len(left) > 4 {
			t.Fatalf("left behind: %v", left)
		}
	}

	// A signature that does not hold, or another image under the same disk,
	// changes nothing.
	unsigned, path, print := imageFile(t, "kept", nil)
	if e := keep(unsigned, nil, path); e != "" {
		t.Fatal(e)
	}
	signed, _, _ := imageFile(t, "kept", named("Debian"))
	layered, _, _ := imageFile(t, "kept", func(m map[string]any) {
		named("Layer")(m)
		m["format"] = isletfile.Format
		m["from"] = map[string]any{"name": "Debian", "version": "1", "sha256": strings.Repeat("d", 64), "capacity": 1073741824}
	})
	_ = keep(signed, isletfile.Sign(signed, unknown), path)
	if e := keep(layered, isletfile.Sign(layered, key), path); e == "" {
		t.Fatal("a manifest over another image accepted")
	}
	forged := isletfile.Sign(signed, key)
	forged[len(forged)-3] ^= 1
	if e := keep(signed, forged, path); e == "" {
		t.Fatal("a false signature accepted")
	}
	if got, _ := os.ReadFile(filepath.Join(private, print, "manifest.json")); !bytes.Equal(got, unsigned) {
		t.Fatal("the manifest changed")
	}

	// The islet without publisher of another person does not stand on it;
	// one of this person does, until removed.
	add := func(person string) string {
		t.Helper()
		e, err := s.trusted.Add(envlist.Identity{Person: person, Image: print, System: "linux", Architecture: "amd64"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	add("another")
	id := add(s.person())
	if e := keep(signed, isletfile.Sign(signed, key), path); !strings.Contains(e, "fichier non vérifié") || verified(private, print) {
		t.Fatalf("under an islet without publisher: %q", e)
	}
	if err := s.trusted.Remove(id); err != nil {
		t.Fatal(err)
	}
	if e := keep(signed, isletfile.Sign(signed, key), path); e != "" || !verified(private, print) {
		t.Fatalf("once removed: %q", e)
	}

	// The interface sends no disk for an image already here: the addition
	// alone settles it, once allowed.
	unsigned, path, print = imageFile(t, "added", nil)
	if e := keep(unsigned, nil, path); e != "" {
		t.Fatal(e)
	}
	signed, _, _ = imageFile(t, "added", named("Debian"))
	s.allowed = func() bool { return false }
	if _, err := s.add(t.Context(), signed, isletfile.Sign(signed, key), ""); err == nil || verified(private, print) {
		t.Fatalf("an addition refused changed the image: %v", err)
	}
	s.allowed = func() bool { return true }
	if _, err := s.add(t.Context(), signed, isletfile.Sign(signed, key), ""); err != nil || !verified(private, print) {
		t.Fatalf("added over the disk kept: %v", err)
	}
}

// A new version whose disk is already here from a file nobody trusted
// signed: the interface sends no disk, and the islet takes it.
func TestUpdateOverUnsignedImage(t *testing.T) {
	public, key, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.images, s.session = filepath.Join(t.TempDir(), "images"), os.Getuid()
	space := t.TempDir()
	s.privateSpace = func(string) (string, error) { return space, nil }
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json")), session: os.Getuid(),
		now: func() time.Time { return time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC) }}
	id, err := s.add(t.Context(), testManifest, isletfile.Sign(testManifest, key), "")
	if err != nil {
		t.Fatal(err)
	}
	manifest, path, print := imageFile(t, "new version", func(m map[string]any) { m["version"] = "2" })
	keep := &agentv1.Request{IsletManifest: manifest, IsletDiskPath: path}
	for done := false; !done; time.Sleep(5 * time.Millisecond) {
		state, err := s.keepImage(keep)
		if err != nil || state.Error != "" {
			t.Fatalf("%v, %v", state, err)
		}
		done = state.Finished
	}
	update := &agentv1.Request{Environment: id, IsletManifest: manifest, IsletSignature: isletfile.Sign(manifest, key), IsletCatalogs: signedCatalog(t, key, "1", "2")}
	if err := s.updateIslet(update); err != nil {
		t.Fatal(err)
	}
	if p, ok := s.updates.state.Prepared(id); !ok || p.Image != print {
		t.Fatalf("prepared %+v", p)
	}
	if unsigned, err := isletimages.Unsigned(personalImages(space), print, trustedImage(s.keys())); err != nil || unsigned {
		t.Fatalf("still unsigned: %v", err)
	}
}
