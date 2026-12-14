package netvm

import (
	"path/filepath"
	"testing"
)

// The name the cards give in DHCP goes with the configuration, checked; an
// invalid one is refused, the former kept.
func TestSetHostname(t *testing.T) {
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb")}}
	if err := m.SetHostname("portable-de-lucie"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	c := m.config
	m.mu.Unlock()
	given := m.given(c)
	if given.DhcpHostname != "portable-de-lucie" || ValidateConfig(given) != nil {
		t.Fatalf("given %q", given.DhcpHostname)
	}
	if m.SetHostname("Portable") == nil || m.SetHostname("-a") == nil {
		t.Fatal("invalid host name accepted")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config.DhcpHostname != "portable-de-lucie" {
		t.Fatalf("kept %q", m.config.DhcpHostname)
	}
}
