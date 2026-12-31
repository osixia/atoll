package desktop

import (
	"errors"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/islets"
)

func TestCreationCannotBypassImportPolicy(t *testing.T) {
	app := &App{Islets: &islets.Store{}}
	app.setPolicy(policy.Policy{IsletFilesDisabled: true})
	p := &API{app: app}
	if err := p.StartIsletCreator(""); !errors.Is(err, errIsletFilesDisabled) {
		t.Fatal(err)
	}
	if got := app.creationStatus(); got.CanImport || got.Reason == "" {
		t.Fatalf("%v", got)
	}
	app.setPolicy(policy.Policy{})
	app.setOrganization(policy.Organization{Name: "Atelier", PublicCatalogs: []policy.OrganizationCatalog{{URL: "https://islets.atelier.example/v1/catalog.json", Publisher: "atelier", Key: strings.Repeat("cd", 32)}}})
	if got := app.creationStatus(); got.CanImport || got.Reason == "" {
		t.Fatalf("unsigned local creation accepted: %v", got)
	}
	app.setOrganization(policy.Organization{})
	if got := app.creationStatus(); got.CanImport || got.Reason == "" {
		t.Fatalf("missing agent became standalone: %v", got)
	}
}
