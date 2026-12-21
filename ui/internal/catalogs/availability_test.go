package catalogs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/ui/internal/fetch"
)

func TestSupplementOnlyAbsentImages(t *testing.T) {
	key, trusted := keys(t)
	dir := t.TempDir()
	body := []byte("online")
	index := write(t, dir, key, time.Now(), body)
	remote := index.Items[0]
	local := remote
	local.ID = "base"
	local.Parts = []catalog.Part{{Size: local.Size, SHA256: local.SHA256, URLs: []string{"base.atoll"}}}
	index.Items = append(index.Items, local)
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	signed := Signed{Catalog: index, Raw: raw, Signature: catalog.Sign(raw, key)}
	sum := sha256.Sum256(raw)
	metadata := append(sum[:], 0, 1)
	src := Source{Key: &KeyDir{BusID: installmedia.KeptCatalogsBus, Dir: "0"}, Keys: trusted}
	online := Source{URL: "https://example.org/catalog.json", Keys: trusted}
	downloads := 0
	c := &Catalogs{State: t.TempDir(), ReadKey: func(_ context.Context, _, name string, _ uint64, _ uint32) ([]byte, error) {
		switch name {
		case "0/" + installmedia.KeptAvailability:
			return metadata, nil
		case "0/base.atoll":
			return []byte("broken"), nil
		}
		t.Fatal(name)
		return nil, nil
	}, download: func(_ context.Context, path string, r fetch.Request, _ func(fetch.Report)) error {
		if r.Index != nil {
			b, err := os.ReadFile(filepath.Join(dir, filepath.Base(r.Index.URL)))
			if err != nil {
				return err
			}
			return os.WriteFile(path, b, 0600)
		}
		downloads++
		if r.Parts[0].URLs[0] != "https://example.org/perso.atoll" {
			t.Fatal(r.Parts)
		}
		return os.WriteFile(path, body, 0600)
	}}
	ctx := t.Context()
	available, err := c.Availability(ctx, src, signed)
	if err != nil || !available.Missing(remote) || available.Missing(local) {
		t.Fatal(available, err)
	}
	for _, bad := range [][]byte{nil, sum[:], append(sum[:], 0, 2), make([]byte, len(metadata))} {
		metadata = bad
		if _, err := c.Availability(ctx, src, signed); err == nil {
			t.Fatal("accepted invalid inventory")
		}
	}
	mixed, err := c.WithDownloads(ctx, src, signed, online, []catalog.Item{remote})
	if err != nil {
		t.Fatal(err)
	}
	f, done, err := c.Open(ctx, mixed, remote, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	f.Close()
	done()
	if err != nil || string(data) != string(body) || downloads != 1 {
		t.Fatal(err, downloads)
	}
	f, _, err = c.Open(ctx, mixed, local, nil)
	if err == nil {
		_, err = io.ReadAll(f)
		f.Close()
	}
	if !errors.Is(err, ErrFile) || downloads != 1 {
		t.Fatal("corrupt local image replaced", err, downloads)
	}
	_, other := keys(t)
	wrong := online
	wrong.Keys = other
	if _, err := c.WithDownloads(ctx, src, signed, wrong, []catalog.Item{remote}); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	for _, change := range []string{"version", "architecture", "hash", "id"} {
		changed := remote
		switch change {
		case "version":
			changed.Version = "2"
		case "architecture":
			changed.Architecture = "arm64"
		case "hash":
			changed.SHA256 = sha([]byte("other"))
		case "id":
			changed.ID = "other"
		}
		if _, err := c.WithDownloads(ctx, src, signed, online, []catalog.Item{changed}); !errors.Is(err, ErrRefused) {
			t.Fatal(change, err)
		}
	}
	c.download = func(context.Context, string, fetch.Request, func(fetch.Report)) error {
		return fetch.ErrReason(fetch.ReasonNetwork)
	}
	if _, err := c.WithDownloads(ctx, src, signed, online, []catalog.Item{remote}); !errors.Is(err, ErrUnreachable) {
		t.Fatal("cached listing used for download", err)
	}
}
