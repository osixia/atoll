package hostsettings

import (
	"slices"
	"testing"

	catalog "github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/settings"
)

// An islet imported after the start may receive devices: a smartcard reader
// is offered to it.
func TestImportedIsletReceivesDevices(t *testing.T) {
	catalog.SetImported([]islets.Record{{ID: "islet-9", Name: "Perso"}})
	defer catalog.SetImported(nil)
	allowed, refusal := deviceSupport(item{Kind: settings.KindSmartcard, Bus: settings.BusUSB})
	if refusal != "" || !slices.Contains(allowed, "islet-9") {
		t.Fatalf("allowed %v, refusal %q", allowed, refusal)
	}
}
