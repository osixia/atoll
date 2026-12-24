package main

import (
	"context"
	"errors"
	"log"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
)

// The audit lines of the tries of a code and of the updates that failed
// (ARCHITECTURE.md 13.2): identifiers and words of closed lists alone. Never
// what was typed nor its length, and never the text of an error, which may
// carry an address, a path or what an islet answered.

// What a try of a code is for.
type codeUse string

const (
	useOpen    codeUse = "open"
	useUnlock  codeUse = "unlock"
	useChange  codeUse = "change"
	useRecover codeUse = "recover"
)

// codeOutcome is the word of the outcome err of a try, as vaults.settle
// reads it: unknown stays counted, not-checked is given back.
func codeOutcome(err error) string {
	switch {
	case err == nil:
		return "right"
	case errors.Is(err, errVaultWrong), errors.Is(err, errAdmissionWrong):
		return "wrong"
	case errors.Is(err, errVaultWait):
		return "wait"
	case errors.Is(err, errVaultTPMWait):
		return "tpm-wait"
	case errors.Is(err, errVaultUnanswered), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "unknown"
	}
	return "not-checked"
}

// auditCode writes the try kind (its fields after it) of person, ended by
// err. A try counted, wrong or not known, is written each time: the wait
// between two bounds them. The others, which cost nothing to repeat, are
// grouped.
func auditCode(kind, person, fields string, err error) {
	line := kind
	if validPersonID(person) {
		line += " session=" + person
	}
	outcome := codeOutcome(err)
	line += fields + " outcome=" + outcome
	if outcome == "wrong" || outcome == "unknown" {
		log.Print(line)
		return
	}
	mdmjournal.LogRepeated(line)
}

// auditSystemUpdate writes that the update of the system to version failed
// at step.
func auditSystemUpdate(step, version, reason string) {
	line := "update-failed what=system step=" + step
	if installmedia.ValidVersion(version) {
		line += " version=" + version
	}
	mdmjournal.LogRepeated(line + " reason=" + reason)
}

// auditReturnAsked writes that the administrator, in the session of person,
// had the next start go back from the version of the system from to version; its start is then told as that of
// an update.
func auditReturnAsked(person, version, from string) {
	line := "system-return"
	if validPersonID(person) {
		line += " session=" + person
	}
	if installmedia.ValidVersion(version) && installmedia.ValidVersion(from) {
		line += " version=" + version + " from=" + from
	}
	log.Print(line)
}

// auditUpdateDone writes that an update took effect: the system once its
// start is confirmed (observeTrial), an islet once its new version is
// recorded, its service (what "guest-service") once the islet said so.
func auditUpdateDone(what, id, version string) {
	line := "update-done what=" + what
	if mdmjournal.ValidIslet(id) {
		line += " islet=" + id
	}
	if mdmjournal.ValidVersion(version) {
		line += " version=" + version
	}
	mdmjournal.LogRepeated(line)
}

// auditRestartNeeded writes that an islet was not opened, the delay to
// restart for the update of the system to version being past.
func auditRestartNeeded(version string) {
	line := "islet-refused reason=restart-needed"
	if installmedia.ValidVersion(version) {
		line += " version=" + version
	}
	mdmjournal.LogRepeated(line)
}

// systemUpdateReason is the word of the error of a preparation.
func systemUpdateReason(err error) string {
	switch {
	case errors.Is(err, errSystemChanged):
		return "changed"
	case errors.Is(err, errSystemCurrent):
		return "current"
	case errors.Is(err, errSystemOlder):
		return "older"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "interrupted"
	}
	return "failed"
}

// auditIsletUpdate writes that the islet id did not take its new version
// (what "islet") or the new version of its service (what "guest-service"),
// at step. An id that is not one, given by the interface, is left out.
func auditIsletUpdate(what, step, id string, err error) {
	if err == nil {
		return
	}
	line := "update-failed what=" + what + " step=" + step
	if mdmjournal.ValidIslet(id) {
		line += " islet=" + id
	}
	mdmjournal.LogRepeated(line + " reason=" + isletUpdateReason(err))
}

// errGuestRefused and errGuestTried are told apart in the audit journal.
var (
	errGuestRefused = errors.New("Cet îlot a refusé la mise à jour de son service. La version précédente est conservée.")
	errGuestTried   = errors.New("Une mise à jour de ce service vient d’être essayée. Réessayez dans quelques minutes.")
)

func isletUpdateReason(err error) string {
	switch {
	case errors.Is(err, errIsletRunning):
		return "running"
	case errors.Is(err, errIsletUsed):
		return "used"
	case errors.Is(err, errIsletOffer):
		return "offer"
	case errors.Is(err, isletupdate.ErrDisk):
		return "disk"
	case errors.Is(err, errGuestRefused):
		return "refused"
	}
	return "failed"
}

// auditGuestUpdate writes the failure err of the update of the service of
// an islet. One put off, a sending under way or a try too recent, is not a
// failure: it comes again by itself; nor is a computer without updates of
// the service.
func auditGuestUpdate(step string, r *agentv1.GuestUpdate, err error) {
	switch agentipc.ErrorCodeOf(err) {
	case agentv1.ErrorCode_ERROR_CODE_BUSY, agentv1.ErrorCode_ERROR_CODE_CATALOGUE_MISSING:
		return
	}
	if errors.Is(err, errGuestTried) {
		return
	}
	auditIsletUpdate("guest-service", step, r.GetDestination(), err)
}
