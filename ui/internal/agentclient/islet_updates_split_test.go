package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// splitAgent keeps the requests as the agent would read them, refusing
// those over its limit.
type splitAgent struct {
	requests []*agentv1.Request
	// restartAt is the request answered by another agent, 0 without.
	restartAt int
}

func (a *splitAgent) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	r.ProtocolVersion = agentipc.Version
	b, err := proto.Marshal(r)
	if err != nil || len(b) > agentipc.MaxSize {
		return nil, errors.New("too large")
	}
	a.requests = append(a.requests, r)
	instance := uint64(1)
	if a.restartAt > 0 && len(a.requests) >= a.restartAt {
		instance = 2
	}
	return &agentv1.Response{Instance: instance, IsletUpdatePlan: &agentv1.IsletUpdatePlan{Decision: agentv1.IsletUpdatePlan_DECISION_ASK}}, nil
}

// largeCatalog is a catalog of publisher with count versions of its islet.
func largeCatalog(t *testing.T, publisher string, count int) SignedCatalog {
	t.Helper()
	sum := strings.Repeat("a", 64)
	c := catalog.Catalog{Format: catalog.Format, Publisher: publisher, Name: publisher, Generated: time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)}
	for i := 1; i <= count; i++ {
		v := strconv.Itoa(i)
		c.Items = append(c.Items, catalog.Item{ID: "internet", Islet: "internet", Name: "Internet", Version: v, System: "linux", Architecture: "amd64", Size: 1, SHA256: sum,
			Parts: []catalog.Part{{Size: 1, SHA256: sum, URLs: []string{"https://example.org/internet/internet-" + v + ".atoll"}}}})
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return SignedCatalog{Catalog: raw, Signature: make([]byte, 64)}
}

// Two catalogs of 450 versions do not fit in one request: the first goes
// alone, before the offers, which carry the second.
func TestOfferIsletUpdatesSplitsCatalogs(t *testing.T) {
	a, b := largeCatalog(t, "osixia", 450), largeCatalog(t, "example", 450)
	if len(a.Catalog)+len(b.Catalog) <= agentipc.MaxSize || len(a.Catalog) > agentipc.MaxSize-1024 {
		t.Fatalf("catalogs of %d and %d bytes", len(a.Catalog), len(b.Catalog))
	}
	offers := []IsletUpdateOffer{{Environment: "islet-00000001", Version: "450", Size: 1}, {Environment: "islet-00000002", Version: "450", Size: 1}}
	agent := &splitAgent{}
	c := &Client{IPC: agent}
	if _, p, err := c.OfferIsletUpdates(t.Context(), offers, []SignedCatalog{a, b}); err != nil || p.Decision != "ask" {
		t.Fatalf("%+v, %v", p, err)
	}
	if len(agent.requests) != 2 {
		t.Fatalf("%d requests", len(agent.requests))
	}
	staged, final := agent.requests[0], agent.requests[1]
	if len(staged.IsletUpdateOffers) != 0 || len(staged.IsletCatalogs) != 1 || string(staged.IsletCatalogs[0].Catalog) != string(a.Catalog) {
		t.Fatal("the first catalog not staged alone")
	}
	if len(final.IsletUpdateOffers) != 2 || len(final.IsletCatalogs) != 1 || string(final.IsletCatalogs[0].Catalog) != string(b.Catalog) {
		t.Fatal("the offers without the last catalog")
	}

	// What fits goes in one request.
	agent.requests = nil
	small := largeCatalog(t, "osixia", 2)
	if _, _, err := c.OfferIsletUpdates(t.Context(), offers, []SignedCatalog{small, small}); err != nil || len(agent.requests) != 1 || len(agent.requests[0].IsletCatalogs) != 2 {
		t.Fatalf("%d requests, %v", len(agent.requests), err)
	}

	// An agent restarted in the middle forgot what was staged.
	agent.requests, agent.restartAt = nil, 2
	if _, _, err := c.OfferIsletUpdates(t.Context(), offers, []SignedCatalog{a, b}); !errors.Is(err, errSearchRestarted) {
		t.Fatalf("restart unnoticed: %v", err)
	}

	// A catalog that fits in no request is not sent.
	agent.requests, agent.restartAt = nil, 0
	huge := SignedCatalog{Catalog: make([]byte, agentipc.MaxSize), Signature: make([]byte, 64)}
	if _, _, err := c.OfferIsletUpdates(t.Context(), offers, []SignedCatalog{a, huge}); !errors.Is(err, errCatalogTooLarge) || len(agent.requests) != 0 {
		t.Fatalf("%d requests, %v", len(agent.requests), err)
	}
}

// An update or a renewal by a catalog that fits in no request is refused
// here: the agent, which saw nothing of it, stays available.
func TestUpdateIsletLargeCatalog(t *testing.T) {
	agent := &splitAgent{}
	c := &Client{IPC: agent}
	available := func() bool {
		state, _ := c.Snapshot()
		return state.Available
	}
	if _, _, err := c.IsletUpdates(t.Context(), nil); err != nil || !available() {
		t.Fatalf("agent not available: %v", err)
	}
	agent.requests = nil
	huge := SignedCatalog{Catalog: make([]byte, agentipc.MaxSize), Signature: make([]byte, 64)}
	for name, err := range map[string]error{
		"update":  c.UpdateIslet(t.Context(), "islet-00000001", nil, nil, "", huge),
		"renewal": c.RenewIslet(t.Context(), "islet-00000001", nil, nil, "", huge, Renewal{Automatic: true}),
	} {
		if !errors.Is(err, errCatalogTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(agent.requests) != 0 || !available() {
		t.Errorf("%d requests, available %v", len(agent.requests), available())
	}
	if huge.Fits() {
		t.Error("a catalog over a request fits")
	}
	if !largeCatalog(t, "osixia", 450).Fits() {
		t.Error("a catalog of 450 versions does not fit")
	}
}
