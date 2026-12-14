package desktop

import (
	"context"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// Imposed by the policy, the value is that of the policy; proposed, the
// person's choice goes over it; without a choice, the proposal, else what
// the VM had before the first choice.
func TestAllotmentResolution(t *testing.T) {
	limits := environments.Limits()
	if limits.MemoryMiB < 3072 || limits.CPUs < 2 {
		t.Skip("computer too small for the values of the test")
	}
	a := &App{Preferences: preferences.Load(""), Environments: &environments.Manager{}}
	if err := a.Preferences.SetEnvironmentResources("debian", preferences.Resources{MemoryMiB: 3072, CPUs: 2, BaseMemoryMiB: 2048, BaseCPUs: 1}); err != nil {
		t.Fatal(err)
	}
	if r := a.allotment(context.Background(), "debian"); r.MemoryMiB != 3072 || r.CPUs != 2 || r.DefaultMemoryMiB != 2048 || r.DefaultCPUs != 1 {
		t.Fatalf("chosen: %+v", r)
	}
	a.setPolicy(policy.Policy{Islets: map[string]policy.Islet{"debian": {
		MemoryMiB: &policy.Setting[int]{Value: 2048, Imposed: true}, CPUs: &policy.Setting[int]{Value: 1},
	}}})
	r := a.allotment(context.Background(), "debian")
	if r.MemoryMiB != 2048 || !r.MemoryImposed || r.CPUs != 2 || r.CPUsImposed || r.DefaultCPUs != 1 {
		t.Fatalf("with the policy: %+v", r)
	}
	p := &API{app: a}
	if err := p.SetEnvironmentAllotment("debian", 4096, 0); err == nil {
		t.Fatal("an imposed memory changed")
	}
	if err := p.SetEnvironmentAllotment("debian", 0, 0); err != nil {
		t.Fatal(err)
	}
	if r := a.allotment(context.Background(), "debian"); r.CPUs != 1 {
		t.Fatalf("back to the proposal: %+v", r)
	}
	if got := a.Preferences.EnvironmentResources("debian"); got.BaseMemoryMiB != 2048 || got.BaseCPUs != 1 {
		t.Fatalf("the base is kept: %+v", got)
	}
}
