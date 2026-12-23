package admin

import (
	"log"
	"regexp"
)

// The audit lines of the actions under the administrator code
// (ARCHITECTURE.md 13.2, « Imputation »): each names the person of the
// session by her identifier, nothing without one. Written as the
// key=value lines the copy for the MDM reads (internal/mdmjournal).

var sessionPattern = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// Imputed sets session, which tells the person of the session at the time
// of an action, by her identifier, "" without; called under the lock of
// a, it takes none that may wait for it.
func (a *Admin) Imputed(session func() string) { a.session.Store(&session) }

// Imputation gives the field an audit line of an action under the code
// names, the person of the session, left out when out of its pattern.
func (a *Admin) Imputation() string { return a.imputation() }

// imputation is Imputation, with or without a.mu held.
func (a *Admin) imputation() string {
	if f := a.session.Load(); f != nil {
		if person := (*f)(); sessionPattern.MatchString(person) {
			return " session=" + person
		}
	}
	return ""
}

// Audit writes the audit line kind of an action under the administrator
// code, imputed (Imputation).
func (a *Admin) Audit(kind string) { a.audit(kind) }

// audit is Audit, with or without a.mu held.
func (a *Admin) audit(kind string) { log.Print(kind + a.imputation()) }
