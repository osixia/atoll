package main

import (
	"testing"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"google.golang.org/protobuf/proto"
)

// The copy of the settings of the organization shows how far it is while
// it goes on, at the installation as at the welcome, and nothing after.
func TestOrganizationExportShown(t *testing.T) {
	if v := installView(&installv1.State{Phase: installv1.Phase_PHASE_INSTALLING, ExportPercent: proto.Uint32(40)}); v.ExportPercent == nil || *v.ExportPercent != 40 {
		t.Fatal("installation: not shown", v.ExportPercent)
	}
	if v := installView(&installv1.State{Phase: installv1.Phase_PHASE_INSTALLING, ExportPercent: proto.Uint32(0)}); v.ExportPercent == nil || *v.ExportPercent != 0 {
		t.Fatal("installation: begun, not shown")
	}
	if v := installView(&installv1.State{Phase: installv1.Phase_PHASE_INSTALLING}); v.ExportPercent != nil {
		t.Fatal("installation: shown without a copy")
	}
	if v := installView(&installv1.State{Phase: installv1.Phase_PHASE_INSTALLING, ProtectPercent: proto.Uint32(0), ProtectMinutes: 23}); v.ProtectPercent == nil || *v.ProtectPercent != 0 || v.ProtectMinutes != 23 {
		t.Fatal("installation: protected disk not shown")
	}
	if v := installView(&installv1.State{Phase: installv1.Phase_PHASE_INSTALLING}); v.ProtectPercent != nil {
		t.Fatal("installation: protected disk shown without one")
	}
	if v := installView(&installv1.State{Phase: installv1.Phase_PHASE_DONE, AuthenticatedDiskMissing: true}); !v.AuthenticatedDiskMissing || v.Strong {
		t.Fatal("installation: protected disk missing not shown")
	}
	if v := installView(&installv1.State{Phase: installv1.Phase_PHASE_DONE}); v.AuthenticatedDiskMissing {
		t.Fatal("installation: protected disk said missing without being asked")
	}
	var emitted []VaultView
	v := &VaultAPI{emit: func(view VaultView) { emitted = append(emitted, view) }}
	v.setOrganizationExport(40)
	v.setOrganizationExport(40)
	if view := v.setOrganizationExport(-1); view.OrganizationExport != nil {
		t.Fatal("welcome: shown once ended")
	}
	if len(emitted) != 2 || *emitted[0].OrganizationExport != 40 || emitted[1].OrganizationExport != nil {
		t.Fatal("welcome: told", emitted)
	}
}
