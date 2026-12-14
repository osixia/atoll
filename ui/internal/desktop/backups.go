package desktop

import (
	"context"
	"time"

	"github.com/osixia/atoll/ui/internal/environments"
)

// The local operation stays in the full interface. It never silently forces
// a shutdown and never reopens an environment over the backup dialog.
func (p *API) Backups(id string) (environments.BackupList, error) {
	p.app.mu.Lock()
	ctx := p.app.ctx
	p.app.mu.Unlock()
	return p.app.Environments.Backups(ctx, id)
}

func (p *API) changeBackup(id string, change func(context.Context) error) error {
	defer p.app.noteBackups(id)
	p.app.mu.Lock()
	parent := p.app.ctx
	p.app.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	defer p.app.rememberShown()
	return change(ctx)
}

func (p *API) SaveBackup(id, label string) error {
	return p.changeBackup(id, func(ctx context.Context) error { return p.app.Environments.SaveBackup(ctx, id, label) })
}
func (p *API) RestoreBackup(id, point string) error {
	return p.changeBackup(id, func(ctx context.Context) error { return p.app.Environments.RestoreBackup(ctx, id, point) })
}
func (p *API) DeleteBackup(id, point string) error {
	return p.changeBackup(id, func(ctx context.Context) error { return p.app.Environments.DeleteBackup(ctx, id, point) })
}
