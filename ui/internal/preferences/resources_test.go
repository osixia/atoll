package preferences

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResourcesReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	want := Resources{MemoryMiB: 8192, CPUs: 6, BaseMemoryMiB: 6144, BaseCPUs: 4}
	if err := Load(path).SetEnvironmentResources("islet-1", want); err != nil {
		t.Fatal(err)
	}
	s := Load(path)
	if got := s.EnvironmentResources("islet-1"); got != want {
		t.Fatalf("after restart: got %+v, want %+v", got, want)
	}
	want.MemoryMiB, want.CPUs = 0, 0
	if err := s.SetEnvironmentResources("islet-1", want); err != nil {
		t.Fatal(err)
	}
	if got := Load(path).EnvironmentResources("islet-1"); got != want {
		t.Fatalf("after reset: got %+v, want %+v", got, want)
	}
}

func TestResourcesReloadInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	raw := `{"environmentResources":{"a":{"cpus":-1},"b":{"baseMemoryMiB":1048577},"c":{"cpus":6}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	s := Load(path)
	if s.EnvironmentResources("a") != (Resources{}) || s.EnvironmentResources("b") != (Resources{}) || s.EnvironmentResources("c").CPUs != 6 {
		t.Fatal("only valid choices should survive")
	}
}
