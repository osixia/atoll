package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
	"google.golang.org/protobuf/proto"
)

// searchAgent offers candidates and keeps what a search sends, within the
// limit of a request.
type searchAgent struct {
	trusted    []*agentv1.TrustedCatalog
	candidates []*agentv1.IsletUpdateCandidate
	offers     []*agentv1.IsletUpdateOffer
	catalogs   []*agentv1.SignedCatalog
}

func (s *searchAgent) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	if proto.Size(r) > agentipc.MaxSize {
		return nil, errors.New("too large")
	}
	s.offers = append(s.offers, r.IsletUpdateOffers...)
	s.catalogs = append(s.catalogs, r.IsletCatalogs...)
	return &agentv1.Response{Instance: 1, Catalogs: s.trusted, IsletUpdateCandidates: s.candidates,
		IsletUpdatePlan: &agentv1.IsletUpdatePlan{Decision: agentv1.IsletUpdatePlan_DECISION_ASK}}, nil
}

// versionsCatalog writes a catalog of the computer with count versions of
// the islet debian, the last one its latest.
func versionsCatalog(t *testing.T, publisher string, key ed25519.PrivateKey, count int) string {
	t.Helper()
	sum := strings.Repeat("a", 64)
	c := catalog.Catalog{Format: catalog.Format, Publisher: publisher, Name: publisher, Generated: time.Now().UTC().Truncate(time.Second)}
	for i := 1; i <= count; i++ {
		v := strconv.Itoa(i)
		c.Items = append(c.Items, catalog.Item{ID: "debian", Islet: "debian", Name: "Debian", Version: v, System: "linux", Architecture: "amd64", Size: 1, SHA256: sum,
			Parts: []catalog.Part{{Size: 1, SHA256: sum, URLs: []string{"debian-" + v + ".atoll"}}}})
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > catalog.MaxSize || count > 2 && len(raw) <= agentipc.MaxSize {
		t.Fatalf("catalog of %d bytes", len(raw))
	}
	dir := t.TempDir()
	index := sha256.Sum256(raw)
	for name, b := range map[string][]byte{installmedia.KeptAvailability: append(index[:], 1), catalog.File: raw, catalog.SignatureFile: catalog.Sign(raw, key)} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// A catalog within its own limit but over the one of a request is left out
// with its offers alone: the others are still searched, a renewal imposed
// by the policy included, and the page does not say all is up to date.
func TestIsletSearchLeavesOutLargeCatalog(t *testing.T) {
	const small, large = 2, catalog.MaxItems
	for name, test := range map[string]struct {
		// counts are the versions in the catalogs of the publishers a, b, c.
		counts []int
		// mirror are the versions in a second catalog of a, 0 without.
		mirror     int
		installed  string
		mode       searchSource
		want       []string
		incomplete bool
	}{
		"large first":        {[]int{large, small, small}, 0, "1", onlineSearch, []string{"b", "c"}, true},
		"large last":         {[]int{small, small, large}, 0, "1", onlineSearch, []string{"a", "b"}, true},
		"at the start":       {[]int{small, large, small}, 0, "1", cachedSearch, []string{"a", "c"}, true},
		"large alone":        {[]int{large}, 0, "1", onlineSearch, nil, true},
		"nothing large":      {[]int{small, small, small}, 0, "1", onlineSearch, []string{"a", "b", "c"}, false},
		"large beside":       {[]int{small}, large, "2", onlineSearch, nil, true},
		"large, nothing new": {[]int{large}, 0, strconv.Itoa(large), onlineSearch, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			agent := &searchAgent{}
			store := &islets.Store{Dir: t.TempDir(), Machines: existingUpdateMachines{}}
			var dirs []string
			var first ed25519.PrivateKey
			for i, count := range test.counts {
				publisher := string(rune('a' + i))
				public, key, _ := ed25519.GenerateKey(nil)
				if i == 0 {
					first = key
				}
				agent.trusted = append(agent.trusted, &agentv1.TrustedCatalog{Publisher: publisher, Name: publisher, Key: public})
				dirs = append(dirs, versionsCatalog(t, publisher, key, count))
				id := "islet-0000000" + strconv.Itoa(i+1)
				store.Slots = append(store.Slots, id)
				raw, err := json.Marshal(islets.Record{ID: id, Verified: true, KeyID: isletfile.SignerID(isletfile.Sign(nil, key)), Publisher: publisher, PublisherIslet: "debian", Architecture: "amd64"})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(store.Dir, id), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(store.Dir, id, "islet.json"), raw, 0o600); err != nil {
					t.Fatal(err)
				}
				// The second is a used islet whose renewal is imposed.
				agent.candidates = append(agent.candidates, &agentv1.IsletUpdateCandidate{Environment: id, Publisher: publisher, PublisherIslet: "debian", Version: test.installed, Used: i == 1, RenewImposed: i == 1})
			}
			if test.mirror > 0 {
				dirs = append(dirs, versionsCatalog(t, "a", first, test.mirror))
			}
			if err := store.Load(t.Context()); err != nil {
				t.Fatal(err)
			}
			read := 0
			a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
			a.Preferences, a.Agent, a.Islets = preferences.Load(""), &agentclient.Client{IPC: agent}, store
			a.Catalogs = &catalogs.Catalogs{State: t.TempDir(), ReadKey: keptReader(dirs, &read)}
			next := a.lookForIsletUpdates(t.Context(), test.mode)

			var offered, sent []string
			for _, o := range agent.offers {
				offered = append(offered, string(rune('a'+slices.Index(store.Slots, o.Environment))))
			}
			for _, s := range agent.catalogs {
				var c catalog.Catalog
				if err := json.Unmarshal(s.Catalog, &c); err != nil {
					t.Fatal(err)
				}
				sent = append(sent, c.Publisher)
			}
			slices.Sort(offered)
			slices.Sort(sent)
			if !slices.Equal(offered, test.want) || !slices.Equal(sent, test.want) {
				t.Errorf("offers of %v with the catalogs of %v, want %v", offered, sent, test.want)
			}
			shown := a.isletUpdatesShown()
			if len(shown.Updates)+len(shown.Used) != len(test.want) || (shown.Error != "") != test.incomplete {
				t.Errorf("page: %+v", shown)
			}
			if retry := next == isletUpdatesRetry; retry != (test.incomplete && test.mode == onlineSearch) {
				t.Errorf("next search in %v", next)
			}
		})
	}
}
