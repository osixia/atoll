package desktop

import (
	"context"

	"github.com/osixia/atoll/ui/internal/about"
)

// About is collected only on demand, separately from the bar snapshots,
// for the page À propos or its compact view, shown.
func (p *API) About() about.Report {
	p.app.mu.Lock()
	ctx := p.app.ctx
	visible := p.app.visible && (p.app.view == ViewFull || p.app.view == ViewMini && p.app.device == DeviceAbout)
	p.app.mu.Unlock()
	if !visible {
		return about.Report{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c := about.Collector{}
	if p.app.Agent != nil {
		c.Agent = p.app.Agent.Diagnostics
	}
	if p.app.Gateway != nil {
		c.Gateway = p.app.Gateway.Connected()
	}
	report := c.Collect(ctx)
	p.app.latch(report)
	return report
}
