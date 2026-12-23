package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

func TestImageStorageLocalScopeAndManualFiles(t *testing.T) {
	for _, choice := range []string{"computer", "personal", "other-key", "other-publisher", "manual", "wrong-disk", "wrong-architecture", "tampered"} {
		t.Run(choice, func(t *testing.T) {
			s, _, _ := testIslets(t, true)
			root := t.TempDir()
			space := t.TempDir()
			s.images, s.session = filepath.Join(root, "images"), os.Getuid()
			s.privateSpace = func(string) (string, error) { return space, nil }
			public, key, _ := ed25519.GenerateKey(nil)
			s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
			raw, disk, print := imageFile(t, "private or common", nil)
			m, err := isletfile.ParseManifest(raw)
			if err != nil {
				t.Fatal(err)
			}
			entry := catalog.Item{ID: "internet", Islet: m.Publisher.Islet, Name: m.Name, Version: m.Version, System: m.System, Architecture: m.Architecture, Disk: print, Size: m.Disk.Size, SHA256: strings.Repeat("a", 64), Parts: []catalog.Part{{Size: m.Disk.Size, SHA256: strings.Repeat("a", 64), URLs: []string{"internet.atoll"}}}}
			s.commonKeys = func() []isletfile.Key {
				switch choice {
				case "personal":
					return nil
				case "other-key":
					other, _, _ := ed25519.GenerateKey(nil)
					return []isletfile.Key{{Publisher: "osixia", Public: other}}
				case "other-publisher":
					return []isletfile.Key{{Publisher: "other", Public: public}}
				}
				return s.keys()
			}
			if choice == "wrong-architecture" {
				entry.Architecture = "arm64"
			}
			if choice == "wrong-disk" {
				entry.Disk = strings.Repeat("b", 64)
			}
			index := catalog.Catalog{Format: catalog.Format, Publisher: m.Publisher.ID, Name: "Registre", Generated: time.Now().UTC(), Items: []catalog.Item{entry}}
			body, _ := json.Marshal(index)
			proof := &agentv1.SignedCatalog{Catalog: body, Signature: catalog.Sign(body, key)}
			if choice == "tampered" {
				index.Items[0].Name = "Autre"
				proof.Catalog, _ = json.Marshal(index)
			}
			request := &agentv1.Request{IsletManifest: raw, IsletSignature: isletfile.Sign(raw, key), IsletDiskPath: disk, IsletCatalogs: []*agentv1.SignedCatalog{proof}}
			if choice == "manual" {
				request.IsletCatalogs = nil
			}
			for range 200 {
				state, err := s.keepImage(request)
				if choice == "wrong-disk" || choice == "wrong-architecture" || choice == "tampered" {
					if err == nil {
						t.Fatal("invalid evidence accepted")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if state.Finished {
					if state.Error != "" {
						t.Fatal(state.Error)
					}
					break
				}
				time.Sleep(time.Millisecond)
			}
			personal := choice != "computer"
			if !personal {
				for _, name := range []string{catalog.File, catalog.SignatureFile} {
					info, err := os.Stat(filepath.Join(s.images, print, name))
					if err != nil || info.Mode().Perm() != 0400 {
						t.Fatalf("catalog proof must be private to the agent: %v, %v", info, err)
					}
				}
			}
			if isletimages.Has(s.images, print) == personal {
				t.Fatal("wrong common placement")
			}
			if isletimages.Has(filepath.Join(space, "islets", "references", "images"), print) != personal {
				t.Fatal("wrong personal placement")
			}
		})
	}
}

func TestImageCopyCancellationReleasesItsWork(t *testing.T) {
	k := &imageKeeper{}
	started := make(chan struct{})
	state := k.keepScoped("p1", t.TempDir(), strings.Repeat("a", 64), 10, nil, func() bool { return false }, func(ctx context.Context, _ func(int64)) error { close(started); <-ctx.Done(); return ctx.Err() })
	if state.Finished {
		t.Fatal("copy did not start")
	}
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := k.StopPerson(ctx, "p1"); err != nil {
		t.Fatal(err)
	}
	if len(k.jobs) != 0 {
		t.Fatal("cancelled work retained")
	}
}
