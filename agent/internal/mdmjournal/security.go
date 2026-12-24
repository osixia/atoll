package mdmjournal

import (
	"math"
	"strconv"

	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
)

// The words of the lines of the codes, the vaults, the tunnels and the
// updates (ARCHITECTURE.md 13.2), closed lists: a line with any other is
// given with the value unspecified, or not at all without its state.

var codeUses = map[string]mdmreportv1.CodeUse{
	"open":    mdmreportv1.CodeUse_CODE_USE_OPEN,
	"unlock":  mdmreportv1.CodeUse_CODE_USE_UNLOCK,
	"change":  mdmreportv1.CodeUse_CODE_USE_CHANGE,
	"recover": mdmreportv1.CodeUse_CODE_USE_RECOVER,
}

var codeChecks = map[string]mdmreportv1.CodeCheck{
	"code":          mdmreportv1.CodeCheck_CODE_CHECK_VAULT,
	"pin":           mdmreportv1.CodeCheck_CODE_CHECK_TPM,
	"key":           mdmreportv1.CodeCheck_CODE_CHECK_SECURITY_KEY,
	"recovery":      mdmreportv1.CodeCheck_CODE_CHECK_RECOVERY_CODE,
	"administrator": mdmreportv1.CodeCheck_CODE_CHECK_ADMINISTRATOR,
}

var codeOutcomes = map[string]mdmreportv1.CodeOutcome{
	"right":       mdmreportv1.CodeOutcome_CODE_OUTCOME_RIGHT,
	"wrong":       mdmreportv1.CodeOutcome_CODE_OUTCOME_WRONG,
	"wait":        mdmreportv1.CodeOutcome_CODE_OUTCOME_WAIT,
	"tpm-wait":    mdmreportv1.CodeOutcome_CODE_OUTCOME_TPM_WAIT,
	"unknown":     mdmreportv1.CodeOutcome_CODE_OUTCOME_UNKNOWN,
	"not-checked": mdmreportv1.CodeOutcome_CODE_OUTCOME_NOT_CHECKED,
}

var vaultClosings = map[string]mdmreportv1.VaultClosing{
	"asked":       mdmreportv1.VaultClosing_VAULT_CLOSING_ASKED,
	"session-end": mdmreportv1.VaultClosing_VAULT_CLOSING_SESSION_END,
	"shutdown":    mdmreportv1.VaultClosing_VAULT_CLOSING_SHUTDOWN,
	"lock-delay":  mdmreportv1.VaultClosing_VAULT_CLOSING_LOCK_DELAY,
	"battery":     mdmreportv1.VaultClosing_VAULT_CLOSING_BATTERY,
	"unknown":     mdmreportv1.VaultClosing_VAULT_CLOSING_UNKNOWN,
}

// tunnelStates are by state, or by reason for a tunnel down.
var tunnelStates = map[string]mdmreportv1.TunnelState{
	"up":     mdmreportv1.TunnelState_TUNNEL_STATE_UP,
	"direct": mdmreportv1.TunnelState_TUNNEL_STATE_DIRECT,
	"lost":   mdmreportv1.TunnelState_TUNNEL_STATE_LOST,
	"ended":  mdmreportv1.TunnelState_TUNNEL_STATE_ENDED,
	"failed": mdmreportv1.TunnelState_TUNNEL_STATE_FAILED,
}

var tunnelFailures = map[string]mdmreportv1.TunnelFailure{
	"network":            mdmreportv1.TunnelFailure_TUNNEL_FAILURE_NETWORK,
	"unavailable":        mdmreportv1.TunnelFailure_TUNNEL_FAILURE_UNAVAILABLE,
	"not-prepared":       mdmreportv1.TunnelFailure_TUNNEL_FAILURE_NOT_PREPARED,
	"refused":            mdmreportv1.TunnelFailure_TUNNEL_FAILURE_REFUSED,
	"server-untrusted":   mdmreportv1.TunnelFailure_TUNNEL_FAILURE_SERVER_UNTRUSTED,
	"algorithms-refused": mdmreportv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS_REFUSED,
	// The MDM is told a refusal: its list has none for the address given.
	"address-refused": mdmreportv1.TunnelFailure_TUNNEL_FAILURE_REFUSED,
	"name-not-found":  mdmreportv1.TunnelFailure_TUNNEL_FAILURE_NAME_NOT_FOUND,
	"no-answer":       mdmreportv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER,
}

var updateTargets = map[string]mdmreportv1.UpdateTarget{
	"system":        mdmreportv1.UpdateTarget_UPDATE_TARGET_SYSTEM,
	"islet":         mdmreportv1.UpdateTarget_UPDATE_TARGET_ISLET,
	"guest-service": mdmreportv1.UpdateTarget_UPDATE_TARGET_GUEST_SERVICE,
}

var updateSteps = map[string]mdmreportv1.UpdateStep{
	"prepare": mdmreportv1.UpdateStep_UPDATE_STEP_PREPARE,
	"publish": mdmreportv1.UpdateStep_UPDATE_STEP_PUBLISH,
	"trial":   mdmreportv1.UpdateStep_UPDATE_STEP_TRIAL,
	"switch":  mdmreportv1.UpdateStep_UPDATE_STEP_SWITCH,
	"commit":  mdmreportv1.UpdateStep_UPDATE_STEP_COMMIT,
	"install": mdmreportv1.UpdateStep_UPDATE_STEP_INSTALL,
	"return":  mdmreportv1.UpdateStep_UPDATE_STEP_RETURN,

	"state-copy": mdmreportv1.UpdateStep_UPDATE_STEP_STATE_COPY,
}

var updateFailures = map[string]mdmreportv1.UpdateFailure{
	"failed":       mdmreportv1.UpdateFailure_UPDATE_FAILURE_OTHER,
	"origin":       mdmreportv1.UpdateFailure_UPDATE_FAILURE_ORIGIN,
	"interrupted":  mdmreportv1.UpdateFailure_UPDATE_FAILURE_INTERRUPTED,
	"battery":      mdmreportv1.UpdateFailure_UPDATE_FAILURE_BATTERY,
	"source":       mdmreportv1.UpdateFailure_UPDATE_FAILURE_SOURCE,
	"not-recorded": mdmreportv1.UpdateFailure_UPDATE_FAILURE_NOT_RECORDED,
	"changed":      mdmreportv1.UpdateFailure_UPDATE_FAILURE_CHANGED,
	"current":      mdmreportv1.UpdateFailure_UPDATE_FAILURE_CURRENT,
	"older":        mdmreportv1.UpdateFailure_UPDATE_FAILURE_OLDER,
	"not-started":  mdmreportv1.UpdateFailure_UPDATE_FAILURE_NOT_STARTED,
	"running":      mdmreportv1.UpdateFailure_UPDATE_FAILURE_RUNNING,
	"used":         mdmreportv1.UpdateFailure_UPDATE_FAILURE_USED,
	"offer":        mdmreportv1.UpdateFailure_UPDATE_FAILURE_OFFER,
	"disk":         mdmreportv1.UpdateFailure_UPDATE_FAILURE_DISK,
	"refused":      mdmreportv1.UpdateFailure_UPDATE_FAILURE_REFUSED,
}

// securityEvent fills e with r, a line of the codes, the vaults, the
// tunnels, the updates or an islet refused; false for any other, or one without what it
// tells. checked gives a field that matches a pattern.
func securityEvent(e *mdmreportv1.AuditEvent, r Record, checked func(string, interface{ MatchString(string) bool }) string) bool {
	f := r.Fields
	n, _ := strconv.ParseUint(f["repeated"], 10, 64)
	repeats := uint32(min(n, math.MaxUint32))
	session := checked("session", personID)
	switch r.Kind {
	case "vault-code", "activation-code", "admin-code-refused":
		try := &mdmreportv1.CodeTry{Session: session, Outcome: codeOutcomes[f["outcome"]], Repeats: repeats}
		switch r.Kind {
		case "vault-code":
			try.Use, try.Check = codeUses[f["use"]], codeChecks[f["by"]]
		case "activation-code":
			try.Use = mdmreportv1.CodeUse_CODE_USE_ACTIVATION
		default:
			try.Use, try.Outcome = mdmreportv1.CodeUse_CODE_USE_ADMINISTRATOR, codeOutcomes[f["reason"]]
		}
		if try.Outcome == 0 {
			return false
		}
		e.Event = &mdmreportv1.AuditEvent_CodeTry{CodeTry: try}
	case "vault-created":
		e.Event = &mdmreportv1.AuditEvent_VaultChange{VaultChange: &mdmreportv1.VaultChange{Session: session, State: mdmreportv1.VaultState_VAULT_STATE_CREATED}}
	case "vault-closed":
		e.Event = &mdmreportv1.AuditEvent_VaultChange{VaultChange: &mdmreportv1.VaultChange{Session: session, State: mdmreportv1.VaultState_VAULT_STATE_CLOSED, Closing: vaultClosings[f["reason"]]}}
	case "tunnel":
		state := f["state"]
		if state == "down" {
			state = f["reason"]
		}
		tunnel := &mdmreportv1.TunnelChange{Id: checked("id", tunnelID), State: tunnelStates[state], Repeats: repeats}
		if tunnel.State == 0 {
			return false
		}
		if tunnel.State == mdmreportv1.TunnelState_TUNNEL_STATE_FAILED {
			tunnel.Failure = tunnelFailures[f["reason"]]
		}
		e.Event = &mdmreportv1.AuditEvent_TunnelChange{TunnelChange: tunnel}
	case "update-failed", "update-done":
		update := &mdmreportv1.UpdateResult{Target: updateTargets[f["what"]], Version: checked("version", version), Islet: checked("islet", isletID),
			Done: r.Kind == "update-done", Repeats: repeats}
		if update.Target == 0 {
			return false
		}
		if !update.Done {
			update.Step, update.Failure = updateSteps[f["step"]], updateFailures[f["reason"]]
		}
		e.Event = &mdmreportv1.AuditEvent_UpdateResult{UpdateResult: update}
	case "state-returned":
		back := &mdmreportv1.StateReturned{Version: checked("version", version), From: checked("from", version)}
		if back.Version == "" || back.From == "" {
			return false
		}
		e.Event = &mdmreportv1.AuditEvent_StateReturned{StateReturned: back}
	case "islet-refused":
		if checked("reason", restartNeeded) == "" {
			return false
		}
		e.Event = &mdmreportv1.AuditEvent_IsletRefused{IsletRefused: &mdmreportv1.IsletRefused{Version: checked("version", version), Repeats: repeats}}
	default:
		return false
	}
	return true
}
