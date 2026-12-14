package desktop

import "github.com/osixia/atoll/ui/internal/environments"

// EnvironmentResources is separate from Snapshot so the bars and hidden
// pages never collect resource statistics.
func (p *API) EnvironmentResources(id string) (environments.Resources, error) {
	p.app.mu.Lock()
	ctx, visible := p.app.ctx, p.app.visible && p.app.view == ViewFull
	p.app.mu.Unlock()
	if !visible {
		return environments.Resources{}, nil
	}
	resources, err := p.app.Environments.Resources(ctx, id)
	if err == nil && resources.SharedBaseBytes == nil && p.app.Islets != nil {
		resources.SharedBaseBytes = p.app.Islets.SharedBaseBytes(id)
	}
	return resources, err
}
