package desktop

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/islets"
)

func TestIsletDownloadRateFollowsComputer(t *testing.T) {
	a := new(App)
	if got := a.isletDownloadRate(automaticDownload); got != 2<<20 {
		t.Fatalf("default rate: %d", got)
	}
	for _, rate := range []int{64, 1, 0} {
		a.setComputer(policy.Computer{UpdateDownloadMiB: &policy.Setting[int]{Value: rate, Imposed: true}})
		if got := a.isletDownloadRate(manualDownload); got != 0 {
			t.Fatalf("manual download limited to %d bytes/s", got)
		}
		if got := a.isletDownloadRate(automaticDownload); got != int64(rate)*1024*1024 {
			t.Fatalf("%d MiB/s became %d bytes/s", rate, got)
		}
	}
}

func TestIsletDownloadOffline(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "atelier", Public: public}}
	dir := keptCatalog(t, "atelier", private)
	read := 0
	a := &App{Catalogs: &catalogs.Catalogs{State: t.TempDir(), ReadKey: keptReader([]string{dir}, &read)}}
	kept := a.Catalogs.ComputerCatalogs(t.Context())
	if len(kept) != 1 {
		t.Fatalf("computer catalogs: %d", len(kept))
	}
	for _, src := range []catalogs.Source{{Keys: keys, Dir: dir}, {Keys: keys, Key: kept[0]}} {
		c, err := a.Catalogs.Read(t.Context(), src)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []isletDownload{automaticDownload, manualDownload} {
			file, done, err := a.openCatalogItem(t.Context(), src, c.Items[0], mode, func(islets.Progress) {
				t.Error("network download for an offline file")
			})
			if err != nil {
				t.Fatal(err)
			}
			n, err := io.Copy(io.Discard, file)
			file.Close()
			done()
			if err != nil || n != c.Items[0].Size {
				t.Fatalf("offline copy: %d bytes, %v", n, err)
			}
		}
	}
}

type existingUpdateMachines struct{ islets.Machines }

func (existingUpdateMachines) Defined(context.Context, string) (bool, error) { return true, nil }

func TestIsletUpdatesKeepOriginalSigner(t *testing.T) {
	old := trustPublisher(t, "atelier")
	key := trustPublisher(t, "atelier")
	store := &islets.Store{Dir: t.TempDir(), Machines: existingUpdateMachines{}, Slots: []string{"first", "second"}}
	for i, signer := range []string{isletfile.SignerID(isletfile.Sign(nil, old)), isletfile.SignerID(isletfile.Sign(nil, key))} {
		id := store.Slots[i]
		dir := filepath.Join(store.Dir, id)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(islets.Record{ID: id, Verified: true, KeyID: signer, Publisher: "atelier", PublisherIslet: "debian", Architecture: "amd64"})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "islet.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	read := 0
	a := &App{Islets: store, Catalogs: &catalogs.Catalogs{State: t.TempDir(),
		ReadKey: keptReader([]string{keptCatalog(t, "atelier", key)}, &read)}}
	var candidates []agentclient.IsletUpdateCandidate
	for _, id := range store.Slots {
		candidates = append(candidates, agentclient.IsletUpdateCandidate{Environment: id, Publisher: "atelier", PublisherIslet: "debian", Version: "0"})
	}
	found, _ := a.findIsletUpdates(t.Context(), candidates, cachedSearch)
	if len(found) != 1 || found[0].candidate.Environment != "second" {
		t.Fatalf("unexpected offers: %v", found)
	}
}
