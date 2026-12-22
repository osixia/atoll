package main

import (
	"context"
	"log"

	"github.com/osixia/atoll/contracts/apparmor"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withAppArmorOff adds to every response, in an added session only, that
// AppArmor is off on the Linux of the person: the programs of Atoll, QEMU
// and swtpm then run without their profile (ARCHITECTURE.md 10, « Profils
// AppArmor d’Atoll »). A grave anomaly of the bars (ARCHITECTURE.md 10.7).
// Read once, at the start: AppArmor is turned on or off only at the start
// of Linux. Not in ACTION_DIAGNOSTICS, whose components are fixed.
func withAppArmorOff(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return appArmorOffNotice(call, iso, apparmor.Active)
}

func appArmorOffNotice(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool, active func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	if iso || active() {
		return call
	}
	log.Print("apparmor: off on this computer, the programs of Atoll run without their profile")
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil && r.Action != agentv1.Action_ACTION_DIAGNOSTICS {
			response.Diagnostics = append(response.Diagnostics, &agentv1.DiagnosticComponent{Id: "apparmor", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED})
		}
		return response
	}
}
