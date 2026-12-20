package desktop

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/fetch"
)

type publicationAgent struct {
	requests int
	source   *agentv1.TrustedCatalog
}

func (a *publicationAgent) Call(_ context.Context, req *agentv1.Request) (*agentv1.Response, error) {
	if req.Action == agentv1.Action_ACTION_ISLET_AUTHORITIES {
		a.requests++
		return &agentv1.Response{IsletAuthorities: []byte{byte(a.requests)}}, nil
	}
	return &agentv1.Response{Instance: 1, Revision: 1, Installation: agentv1.Installation_INSTALLATION_ISO, Catalogs: []*agentv1.TrustedCatalog{a.source}}, nil
}

func TestCatalogPublicationScope(t *testing.T) {
	const relay = "https://" + fetch.PublicationHost + "/v1/catalog.json"
	for _, tc := range []struct {
		url               string
		builtin, official bool
	}{{relay, true, true}, {relay, false, false}, {"https://other.example.org/v1/catalog.json", true, false}} {
		ipc := &publicationAgent{source: &agentv1.TrustedCatalog{Builtin: tc.builtin, Publisher: "osixia", Url: tc.url, Key: make([]byte, 32)}}
		a := &App{Agent: &agentclient.Client{IPC: ipc}}
		if err := a.Agent.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
		src, ok := a.catalogSource(catalogTrusted + "osixia")
		if !ok || src.Shared != tc.builtin || (len(a.commonCatalogKeys()) != 0) != tc.builtin || (src.Publication != nil) != tc.official || ipc.requests != 0 {
			t.Fatal("unexpected trust or eager request", tc)
		}
		if !tc.official {
			continue
		}
		for i := 1; i <= 2; i++ {
			b, err := src.Publication(t.Context())
			if err != nil || len(b) != 1 || int(b[0]) != i || len(a.Agent.Catalogs()) != 1 {
				t.Fatal("stale authorities or overwritten snapshot", err)
			}
		}
	}
}
