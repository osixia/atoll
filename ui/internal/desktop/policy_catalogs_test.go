package desktop

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

const (
	givenURL   = "https://islets.prive.example/v1/catalog.json"
	givenToken = "deploy:jeton-de-la-personne"
)

// givenAgent keeps the policy as osixia-atoll-agent does, and the tokens
// apart, in the space of the person; it lists the catalogs the policy
// gives, and the token of one to whoever asks (asked counts them).
type givenAgent struct {
	kept   policy.Policy
	tokens map[string]string
	asked  int
}

func (g *givenAgent) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	response := &agentv1.Response{}
	switch r.Action {
	case agentv1.Action_ACTION_SET_POLICY:
		p, err := policy.ParseKeeping(r.Policy, g.kept)
		if err != nil {
			return &agentv1.Response{Error: err.Error()}, nil
		}
		g.kept = p
	case agentv1.Action_ACTION_SET_CATALOG_TOKEN:
		switch {
		case r.CatalogToken == "":
			delete(g.tokens, r.Catalog.GetUrl())
		case !g.kept.GivesCatalog(r.Catalog.GetUrl()):
			return &agentv1.Response{Error: "Ce catalogue n’est plus dans les réglages de cette personne."}, nil
		default:
			g.tokens[r.Catalog.GetUrl()] = r.CatalogToken
		}
	case agentv1.Action_ACTION_CATALOG_TOKEN:
		g.asked++
		if token := g.tokens[r.Catalog.GetUrl()]; token != "" && g.kept.GivesCatalog(r.Catalog.GetUrl()) {
			return &agentv1.Response{CatalogToken: token}, nil
		}
		return &agentv1.Response{Error: "Ce catalogue ne peut pas être lu pour le moment."}, nil
	}
	data, _ := json.Marshal(g.kept.WithoutSecrets())
	response.Policy, response.Computer, response.Organization = data, []byte(`{}`), []byte(`{}`)
	for publisher, c := range g.kept.Catalogs {
		response.Catalogs = append(response.Catalogs, &agentv1.TrustedCatalog{Url: c.URL, Publisher: publisher, Name: c.Name, Key: c.PublicKey(), Given: true})
	}
	return response, nil
}

func givenApp(t *testing.T) (*App, *givenAgent) {
	t.Helper()
	agent := &givenAgent{kept: policy.Policy{Catalogs: map[string]policy.PrivateCatalog{
		"prive": {URL: givenURL, Name: "Privé", Key: strings.Repeat("ab", 32)},
	}}, tokens: map[string]string{givenURL: givenToken}}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	a.Catalogs = &catalogs.Catalogs{State: t.TempDir()}
	a.readDocumentsAgain(context.Background())
	return a, agent
}

// The administrator sees the catalogs the policy gives, never their token;
// another rule changed keeps it, and removing the catalog takes it away.
func TestPolicyCatalogsWriteOnly(t *testing.T) {
	a, agent := givenApp(t)
	api := &API{app: a}
	if got := a.policyCatalogs(); len(got) != 1 || got[0] != (PolicyCatalogView{Publisher: "prive", Name: "Privé", URL: givenURL}) {
		t.Fatalf("view: %+v", got)
	}
	if data, _ := json.Marshal(a.snapshot()); strings.Contains(string(data), "jeton-de-la-personne") {
		t.Fatal("token in the state of the page")
	}
	if err := api.SetPolicyRule("otherWifi", false); err != nil {
		t.Fatal(err)
	}
	if agent.tokens[givenURL] != givenToken {
		t.Fatalf("token lost by another rule: %+v", agent.tokens)
	}
	// A token is given, never emptied: an empty one is refused before
	// anything is read.
	if err := api.SetPolicyCatalogToken("prive", ""); err == nil || agent.tokens[givenURL] != givenToken {
		t.Fatalf("emptied: %v", err)
	}
	if err := api.SetPolicyCatalogToken("inconnu", "autre"); err == nil {
		t.Fatal("token of an unknown catalog")
	}
	if err := api.RemovePolicyCatalog("prive"); err != nil {
		t.Fatal(err)
	}
	if agent.kept.Catalogs != nil || len(a.policyCatalogs()) != 0 || len(agent.tokens) != 0 {
		t.Fatalf("removed: %+v %v", agent.kept.Catalogs, agent.tokens)
	}
	if err := api.RemovePolicyCatalog("prive"); err == nil {
		t.Fatal("removed twice")
	}
}

// A catalog the policy gives is read with the token osixia-atoll-agent
// gives at that moment, never kept by the interface, and the person
// cannot stop using it.
func TestGivenCatalogSource(t *testing.T) {
	a, agent := givenApp(t)
	var found bool
	for _, s := range a.catalogSources() {
		if s.URL != givenURL {
			continue
		}
		found = true
		if s.Shared || s.removable || s.Token != givenToken || s.name != "Privé" {
			t.Fatalf("source: %+v", s)
		}
	}
	if !found || agent.asked != 1 {
		t.Fatalf("found %v, asked %d", found, agent.asked)
	}
	if a.Catalogs.Token(givenURL) != "" {
		t.Fatal("token kept by the interface")
	}
	// Its token taken away: read without it.
	delete(agent.tokens, givenURL)
	for _, s := range a.catalogSources() {
		if s.URL == givenURL && (s.Shared || s.Token != "" || len(a.commonCatalogKeys()) != 0) {
			t.Fatalf("token after its removal: %+v", s)
		}
	}
}

func TestPublicCatalogNeverUsesPersonalToken(t *testing.T) {
	public := policy.OrganizationCatalog{URL: "https://catalog.example.org/v1/catalog.json", Publisher: "atelier", Key: strings.Repeat("cd", 32)}
	for _, builtin := range []bool{false, true} {
		source := &agentv1.TrustedCatalog{Url: public.URL, Publisher: public.Publisher, Key: public.PublicKey(), ServerPin: strings.Repeat("12", 32), Builtin: builtin}
		agent := &publicationAgent{source: source}
		a := &App{Agent: &agentclient.Client{IPC: agent}, Catalogs: &catalogs.Catalogs{State: t.TempDir()}}
		if err := a.Agent.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !builtin {
			a.setOrganization(policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{public}})
		}
		if err := a.Catalogs.SetPinnedToken(source.Url, source.ServerPin, source.Key, givenToken); err != nil {
			t.Fatal(err)
		}
		if src, ok := a.catalogSource(catalogTrusted + source.Publisher); !ok || !src.Shared || src.Token != "" {
			t.Fatal("public catalog read as personal")
		}
		if _, err := a.readPolicyCatalog("https://CATALOG.example.org:443/v1/catalog.json", source.Key, givenToken); err != errPolicyCatalogTaken {
			t.Fatalf("public address not rejected before sending a token: %v", err)
		}
	}
}

func TestPublicCatalogSupersedesPrivateAddress(t *testing.T) {
	a, agent := givenApp(t)
	a.setOrganization(policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{{URL: givenURL, Publisher: "atelier", Key: strings.Repeat("cd", 32)}}})
	if _, ok := a.catalogSource(catalogTrusted + "prive"); ok || agent.asked != 0 {
		t.Fatal("stale private catalog still receives a token")
	}
	if err := NewAPI(a).SetPolicyCatalogToken("prive", givenToken); err != errPolicyCatalogTaken {
		t.Fatal(err)
	}
}
