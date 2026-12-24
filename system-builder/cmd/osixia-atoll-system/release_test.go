package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/distribution"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/system-builder/internal/sbom"
)

func TestCheckPublicationKey(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	k := hex.EncodeToString(public)
	catalogs := []distribution.Catalog{{Publisher: "osixia", Key: k}}
	if err := checkPublicationKey(key, catalogs, nil); err != nil {
		t.Fatal(err)
	}
	if checkPublicationKey(key, catalogs, []string{strings.ToUpper(k)}) == nil {
		t.Fatal("revoked key accepted")
	}
	// No key in this build yet, or that of another.
	for _, other := range []string{"", strings.Repeat("ab", 32)} {
		if checkPublicationKey(key, []distribution.Catalog{{Publisher: "osixia", Key: other}}, nil) == nil {
			t.Fatal("unknown key accepted")
		}
	}
}

func TestRelease(t *testing.T) {
	const version = "1.2.3"
	iso := "osixia-atoll-" + version + ".iso"
	inventory := "uki/osixia-atoll-" + version + ".cdx.json"
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	document := func(kind, name, v string, components ...sbom.Component) []byte {
		d := sbom.New(kind, name, v)
		d.Components = append(d.Components, components...)
		b, err := d.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// A build with its packages; change alters it before the release.
	prepare := func(t *testing.T, change func(write func(string, []byte))) (string, []stationPackage) {
		dir := t.TempDir()
		write := func(name string, b []byte) {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		m := installmedia.Manifest{Version: version, OS: "osixia-atoll", Ref: "osixia-atoll/forky/x86_64", Commit: strings.Repeat("ab", 32), UKIs: map[string]installmedia.UKI{}}
		for _, slot := range []string{"a", "b"} {
			sum := sha256.Sum256([]byte(slot))
			name := installmedia.UKIName(version, slot)
			m.UKIs[slot] = installmedia.UKI{Name: name, SHA256: hex.EncodeToString(sum[:])}
			write("uki/"+name, []byte(slot))
		}
		b, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		write("uki/manifest.json", b)
		write("uki/manifest.sig", []byte("signature"))
		write("uki/trust.json", []byte("trust"))
		write("uki/osixia-atoll-1.2.2-a.efi", []byte("before"))
		write(inventory, document("operating-system", "osixia-atoll", version, sbom.Component{Type: "library", Group: "deb", Name: "osixia-atoll-ui", Version: version}))
		write("repo/config", []byte("[core]\n"))
		write("iso/"+iso, []byte("iso"))
		write("deb/ui.deb.cdx.json", document("application", "osixia-atoll-ui", version))
		if change != nil {
			change(write)
		}
		return dir, []stationPackage{{filepath.Join(dir, "deb/ui.deb"), "osixia-atoll-ui", version}}
	}

	built, packages := prepare(t, nil)
	out := filepath.Join(built, "release")
	if err := release(built, version, packages, key, out); err != nil {
		t.Fatal(err)
	}
	digest, err := os.ReadFile(filepath.Join(out, iso+".sha256"))
	sum := sha256.Sum256([]byte("iso"))
	if err != nil || string(digest) != hex.EncodeToString(sum[:])+"  "+iso+"\n" {
		t.Fatal(string(digest), err)
	}
	signature, err := os.ReadFile(filepath.Join(out, iso+".sha256.sig"))
	if err != nil || !ed25519.Verify(public, digest, signature) {
		t.Fatal("signature", err)
	}
	for _, name := range []string{iso, "osixia-atoll-1.2.3.cdx.json", "inventories/ui.deb.cdx.json", "updates/repo/config", "updates/uki/manifest.json", "updates/uki/manifest.sig", "updates/uki/trust.json", "updates/uki/osixia-atoll-1.2.3-b.efi"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "updates/uki/osixia-atoll-1.2.2-a.efi")); err == nil {
		t.Error("UKI of an earlier version published")
	}

	for name, change := range map[string]func(func(string, []byte)){
		"altered UKI": func(write func(string, []byte)) { write("uki/osixia-atoll-1.2.3-a.efi", []byte("x")) },
		"package missing from the system": func(write func(string, []byte)) {
			write(inventory, document("operating-system", "osixia-atoll", version))
		},
		"inventory of another version": func(write func(string, []byte)) {
			write(inventory, document("operating-system", "osixia-atoll", "1.2.2"))
		},
		"package inventory of another version": func(write func(string, []byte)) {
			write("deb/ui.deb.cdx.json", document("application", "osixia-atoll-ui", "1.2.2"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			built, packages := prepare(t, change)
			out := filepath.Join(built, "release")
			if release(built, version, packages, key, out) == nil {
				t.Fatal("published")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("something was written", err)
			}
		})
	}
}
