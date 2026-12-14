package netvm

import (
	"os"
	"path/filepath"
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
)

// Both saved and imposed Wi-Fi networks belong to the open personal space.
func TestPersonalWiFi(t *testing.T) {
	store := filepath.Join(t.TempDir(), "network.pb")
	m := &Manager{Config: Config{Store: store}}
	files, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	if err := m.Reload(files); err != nil {
		t.Fatal(err)
	}
	rules := Rules{OrgWiFis: []OrgWiFi{{
		Key: "bureau", SSID: []byte("Bureau"), Security: netvmv1.Security_SECURITY_PERSONAL,
		Password: "org password", Imposed: true,
	}}}
	if err := m.SetRules(t.Context(), rules); err != nil {
		t.Fatal(err)
	}
	home := &netvmv1.Connection{Id: "000000000002", Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "home password"}
	if err := m.change(func(c *netvmv1.Config) error { c.Connections = append(c.Connections, home); return nil }); err != nil {
		t.Fatal(err)
	}
	kept, err := readStore(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Connections) != 0 {
		t.Fatal("Wi-Fi connections persisted at the computer")
	}
	personal := readPersonal(files)
	if personal == nil {
		t.Fatal("missing personal Wi-Fi configuration")
	}
	organization := byName(personal, "Bureau")
	if organization == nil || !organization.Organization || organization.Password != "org password" {
		t.Fatal("imposed Wi-Fi missing from the personal configuration")
	}
	if byName(personal, "Maison") == nil {
		t.Fatal("saved Wi-Fi missing from the personal configuration")
	}
	if err := m.Reload(personaldir.Closed{}); err != nil {
		t.Fatal(err)
	}
	if len(m.config.Connections) != 0 {
		t.Fatal("Wi-Fi connections available with the personal space closed")
	}
	if err := m.Reload(files); err != nil {
		t.Fatal(err)
	}
	if byName(m.config, "Maison") == nil || byName(m.config, "Bureau") == nil {
		t.Fatal("Wi-Fi connections missing after reopening")
	}
}
