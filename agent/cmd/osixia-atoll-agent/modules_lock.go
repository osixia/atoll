package main

import (
	"context"
	"log"
	"os"
	"strings"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// modulesDisabled is the switch the lock of the modules sets
// (ARCHITECTURE.md 6.0.1, « Chargement des modules verrouillé »).
const modulesDisabled = "/proc/sys/kernel/modules_disabled"

// withModulesLock adds to every response, on our ISO only, that the lock of
// the modules is not set: its service failed, and the loading of modules
// stays open until the restart. A grave anomaly of the bars
// (ARCHITECTURE.md 10.7). Read once, at the start: the switch only goes
// from 0 to 1, never back, and its service runs before osixia-atoll-agent.
// Not in ACTION_DIAGNOSTICS, whose components are fixed.
func withModulesLock(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return modulesLockNotice(call, iso, func() ([]byte, error) { return os.ReadFile(modulesDisabled) })
}

func modulesLockNotice(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool, read func() ([]byte, error)) func(context.Context, *agentv1.Request) *agentv1.Response {
	if !iso {
		return call
	}
	value, err := read()
	if err == nil && strings.TrimSpace(string(value)) == "1" {
		return call
	}
	log.Printf("modules: the loading of modules is not locked (%q, %v)", strings.TrimSpace(string(value)), err)
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil && r.Action != agentv1.Action_ACTION_DIAGNOSTICS {
			response.Diagnostics = append(response.Diagnostics, &agentv1.DiagnosticComponent{Id: "modules", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED})
		}
		return response
	}
}
