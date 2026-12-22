package main

import (
	"context"
	"time"

	"github.com/osixia/atoll/ui/internal/agentclient"
)

// followExport keeps in the view how far the copy of the export folder
// beside an organization file is, from the changes of osixia-atoll-agent
// (ACTION_WATCH), not polled, while ctx lasts and until stop, which clears
// it and gives the view (ARCHITECTURE.md 6.0, « Fichier d’organisation »).
func (v *VaultAPI) followExport(ctx context.Context) (stop func() VaultView) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		client := &agentclient.Client{}
		last := -1
		for ctx.Err() == nil {
			if err := client.Wait(ctx); err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				continue
			}
			if p := client.OrganizationExport(); p != last {
				last = p
				v.setOrganizationExport(p)
			}
		}
	}()
	return func() VaultView {
		cancel()
		<-done
		return v.setOrganizationExport(-1)
	}
}

// setOrganizationExport shows percent, nothing when negative, and gives the
// view.
func (v *VaultAPI) setOrganizationExport(percent int) VaultView {
	v.mu.Lock()
	changed := (v.view.OrganizationExport == nil) != (percent < 0) || v.view.OrganizationExport != nil && *v.view.OrganizationExport != percent
	v.view.OrganizationExport = nil
	if percent >= 0 {
		v.view.OrganizationExport = &percent
	}
	view := v.view
	v.mu.Unlock()
	if changed && v.emit != nil {
		v.emit(view)
	}
	return view
}
