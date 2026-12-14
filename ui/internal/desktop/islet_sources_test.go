package desktop

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/distribution"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/islets"
)

func TestIsletSources(t *testing.T) {
	// That of Osixia with a key, whichever this build has.
	saved := distribution.Catalogs
	t.Cleanup(func() { distribution.Catalogs = saved })
	distribution.Catalogs = []distribution.Catalog{{Name: "Osixia", Publisher: "osixia", URL: "https://islets.atoll.osixia.net/v1/catalog.json", Key: strings.Repeat("ab", 32)}}
	p := &API{app: &App{}}
	// Until osixia-atoll-agent gave the policy, the files are refused.
	if got := p.IsletSources(); got != (IsletSources{Catalog: "Osixia", FilesDisabled: true}) {
		t.Errorf("%+v", got)
	}
	p.app.setPolicy(policy.Policy{})
	if got := p.IsletSources(); got != (IsletSources{Catalog: "Osixia"}) {
		t.Errorf("%+v", got)
	}
	p.app.setPolicy(policy.Policy{IsletFilesDisabled: true})
	p.app.setOrganization(policy.Organization{Name: "Atelier", Catalog: &policy.OrganizationCatalog{URL: "https://islets.atelier.example/v1/catalog.json", Publisher: "atelier", Key: strings.Repeat("cd", 32)}})
	if got := p.IsletSources(); got != (IsletSources{Catalog: "Atelier", Managed: true, FilesDisabled: true}) {
		t.Errorf("%+v", got)
	}
}

// Refusing the files leaves those a trusted key signed: they are still
// listed and read, the import refusing the others (islets.ErrUnverified),
// so that an islet comes from a key without network.
func TestPolicyRefusesUnsignedFilesOnly(t *testing.T) {
	p := &API{app: &App{Islets: &islets.Store{}}}
	p.app.setPolicy(policy.Policy{IsletFilesDisabled: true})
	if found, err := p.IsletFiles(); err != nil || !found.Available {
		t.Errorf("%+v, %v", found, err)
	}
	if p.app.policy().UnverifiedAccepted(p.app.organizationNow()) {
		t.Error("unsigned files accepted")
	}
	if _, err := p.openIslet(context.Background(), IsletFile{Local: true, Path: "../a.atoll"}); err == nil || errors.Is(err, errIsletFilesDisabled) {
		t.Errorf("path: %v", err)
	}
}
