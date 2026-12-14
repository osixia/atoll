package desktop

import (
	"context"
	"errors"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// IsletAllotment is the memory, in MiB, and the processors of an
// environment as its page shows them: what it starts with, what it would
// have without a choice of the person (the value the policy proposes, else
// that of its islet file or of its VM), the bounds of this computer, and
// whether the policy imposes each one.
type IsletAllotment struct {
	MemoryMiB        int  `json:"memoryMiB"`
	CPUs             int  `json:"cpus"`
	DefaultMemoryMiB int  `json:"defaultMemoryMiB"`
	DefaultCPUs      int  `json:"defaultCPUs"`
	MinMemoryMiB     int  `json:"minMemoryMiB"`
	MaxMemoryMiB     int  `json:"maxMemoryMiB"`
	MaxCPUs          int  `json:"maxCPUs"`
	MemoryImposed    bool `json:"memoryImposed"`
	CPUsImposed      bool `json:"cpusImposed"`
}

// base is what the VM of id has without any choice: kept from before the
// first choice, else the wishes of its islet file, else its definition.
func (a *App) base(ctx context.Context, id string, chosen preferences.Resources) environments.Allotment {
	if chosen.BaseMemoryMiB > 0 && chosen.BaseCPUs > 0 {
		return environments.Allotment{MemoryMiB: chosen.BaseMemoryMiB, CPUs: chosen.BaseCPUs}
	}
	if a.Islets != nil {
		for _, r := range a.Islets.List() {
			if r.ID == id && r.MemoryMiB > 0 && r.CPUs > 0 {
				return environments.Allotment{MemoryMiB: r.MemoryMiB, CPUs: r.CPUs}
			}
		}
	}
	if libvirt, ok := a.Environments.Engine.(*environments.Libvirt); ok {
		if r, err := libvirt.DefinedAllotment(ctx, id); err == nil {
			return r
		}
	}
	return environments.Allotment{}
}

// allotment resolves the resources of id: imposed by the policy, else
// chosen on this computer, else proposed by the policy, else its base.
func (a *App) allotment(ctx context.Context, id string) IsletAllotment {
	chosen := a.Preferences.EnvironmentResources(id)
	base := a.base(ctx, id, chosen)
	key := a.isletKey(id)
	given := a.policy().IsletOf(key)
	limits := environments.Limits()
	r := IsletAllotment{DefaultMemoryMiB: base.MemoryMiB, DefaultCPUs: base.CPUs, MinMemoryMiB: environments.MinMemoryMiB,
		MaxMemoryMiB: limits.MemoryMiB, MaxCPUs: limits.CPUs, MemoryImposed: a.policy().MemoryImposed(key), CPUsImposed: a.policy().CPUsImposed(key)}
	if given.MemoryMiB != nil {
		r.DefaultMemoryMiB = given.MemoryMiB.Value
	}
	if given.CPUs != nil {
		r.DefaultCPUs = given.CPUs.Value
	}
	r.MemoryMiB, r.CPUs = r.DefaultMemoryMiB, r.DefaultCPUs
	if chosen.MemoryMiB > 0 && !r.MemoryImposed {
		r.MemoryMiB = chosen.MemoryMiB
	}
	if chosen.CPUs > 0 && !r.CPUsImposed {
		r.CPUs = chosen.CPUs
	}
	fit := environments.Allotment{MemoryMiB: r.MemoryMiB, CPUs: r.CPUs}.Fit()
	fitDefault := environments.Allotment{MemoryMiB: r.DefaultMemoryMiB, CPUs: r.DefaultCPUs}.Fit()
	r.MemoryMiB, r.CPUs, r.DefaultMemoryMiB, r.DefaultCPUs = fit.MemoryMiB, fit.CPUs, fitDefault.MemoryMiB, fitDefault.CPUs
	return r
}

// allot is what the VM of id starts with (environments.Libvirt.Allot).
func (a *App) allot(id string) environments.Allotment {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := a.allotment(ctx, id)
	return environments.Allotment{MemoryMiB: r.MemoryMiB, CPUs: r.CPUs}
}

// EnvironmentAllotment reads the resources of an environment for its page,
// on demand.
func (p *API) EnvironmentAllotment(id string) (IsletAllotment, error) {
	if _, ok := environments.Find(id); !ok {
		return IsletAllotment{}, errors.New("Îlot inconnu.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return p.app.allotment(ctx, id), nil
}

// SetEnvironmentAllotment chooses the memory and the processors of an
// environment on this computer, 0 to go back to what it would have
// without a choice; refused for what the policy imposes. It applies at
// the next start.
func (p *API) SetEnvironmentAllotment(id string, memoryMiB, cpus int) error {
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	a := p.app
	if key := a.isletKey(id); (memoryMiB > 0 && a.policy().MemoryImposed(key)) || (cpus > 0 && a.policy().CPUsImposed(key)) {
		return errImposed
	}
	limits := environments.Limits()
	if memoryMiB != 0 && (memoryMiB < environments.MinMemoryMiB || memoryMiB > limits.MemoryMiB) {
		return errors.New("Cette mémoire ne tient pas sur cet ordinateur.")
	}
	if cpus != 0 && (cpus < 1 || cpus > limits.CPUs) {
		return errors.New("Cet ordinateur n’a pas autant de processeurs.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	chosen := a.Preferences.EnvironmentResources(id)
	// What the VM had before is kept at the first choice: its definition
	// then holds the choices.
	if chosen.BaseMemoryMiB == 0 || chosen.BaseCPUs == 0 {
		base := a.base(ctx, id, chosen)
		chosen.BaseMemoryMiB, chosen.BaseCPUs = base.MemoryMiB, base.CPUs
	}
	chosen.MemoryMiB, chosen.CPUs = memoryMiB, cpus
	return a.Preferences.SetEnvironmentResources(id, chosen)
}

// isletKey names the islet id as the policy names it (policy.NamedIslet):
// an instance by its name and its image, when a trusted key signed its
// file, an environment of base by its identifier. What the interface
// applies itself reads it so; osixia-atoll-agent names the islets by what it
// verified.
func (a *App) isletKey(id string) policy.Named {
	if a.Islets != nil {
		for _, r := range a.Islets.List() {
			if r.ID == id {
				// The name osixia-atoll-agent keeps, drawn for every islet it adds
				// (ARCHITECTURE.md 12.11); that of the record without it.
				instance := r.Instance
				if a.Agent != nil {
					if kept := a.Agent.IsletInstance(id); kept != "" {
						instance = kept
					}
				}
				return policy.NamedIslet(id, instance, r.Publisher, r.PublisherIslet, true)
			}
		}
	}
	return policy.NamedIslet(id, "", "", "", false)
}
