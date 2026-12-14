package preferences

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestHomeOrderPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	order := HomeOrder{Groups: []string{"2", "1"}, Environments: []string{"internet", "ubuntu", "debian"}}
	if err := s.SetHomeOrder(order); err != nil {
		t.Fatal(err)
	}
	order.Groups[0], order.Environments[0] = "4", "changed"
	got := Load(path).HomeOrder()
	if !slices.Equal(got.Groups, []string{"2", "1"}) || !slices.Equal(got.Environments, []string{"internet", "ubuntu", "debian"}) {
		t.Fatalf("reloaded order: %+v", got)
	}
	got.Groups[0] = "3"
	if s.HomeOrder().Groups[0] != "2" {
		t.Fatal("returned order mutated the store")
	}
	for _, invalid := range []HomeOrder{{Groups: []string{"1", "1"}}, {Groups: []string{"0"}}, {Environments: []string{"debian", "debian"}}, {Environments: []string{""}}} {
		if err := s.SetHomeOrder(invalid); err == nil {
			t.Errorf("invalid order accepted: %+v", invalid)
		}
	}
	if s.HomeOrder().Groups[0] != "2" {
		t.Fatal("rejected change replaced the order")
	}
	if s.EnvironmentGroup("debian") != "1" {
		t.Fatal("display order changed membership")
	}
}

func TestInvalidSavedHomeOrderFallsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	if err := os.WriteFile(path, []byte(`{"homeOrder":{"archipelagos":["1","1"],"environments":["debian"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Load(path).HomeOrder(); len(got.Groups) != 0 || len(got.Environments) != 0 {
		t.Fatalf("invalid order loaded: %+v", got)
	}
}
