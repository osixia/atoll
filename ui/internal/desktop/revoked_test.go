package desktop

import (
	"encoding/hex"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/islets"
)

// An installed islet stays verified while its publisher is trusted and its
// key not revoked; the keys trusted are those of the catalogs trusted, the
// preinstalled ones without the agent, less those the policy revokes.
func TestRevokedIslet(t *testing.T) {
	a := &App{}
	preinstalled := catalogs.PreinstalledCatalogs()
	if len(a.trustedKeys()) != len(preinstalled) {
		t.Fatalf("keys %v", a.trustedKeys())
	}
	other := islets.Record{Verified: true, Publisher: "exemple", KeyID: "8899aabbccddeeff"}
	if !a.revokedIslet(other) {
		t.Fatal("islet of a publisher not trusted still verified")
	}
	if !a.revokedIslet(islets.Record{Verified: true, Publisher: "exemple"}) || a.revokedIslet(islets.Record{}) {
		t.Fatal("islet without key")
	}
	for _, p := range preinstalled {
		id := isletfile.KeyID(p.Key)
		r := islets.Record{Verified: true, Publisher: p.Publisher, KeyID: hex.EncodeToString(id[:])}
		if a.revokedIslet(r) {
			t.Fatalf("islet of %s lost", p.Publisher)
		}
		a.setOrganization(policy.Organization{RevokedKeys: []string{hex.EncodeToString(p.Key)}})
		if !a.revokedIslet(r) || len(a.trustedKeys()) != len(preinstalled)-1 {
			t.Fatalf("key of %s revoked by the organisation", p.Publisher)
		}
		a.setOrganization(policy.Organization{})
	}
}
