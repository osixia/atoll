package admin

import (
	"log"
	"regexp"
)

// The audit lines of the actions under the administrator code
// (ARCHITECTURE.md 13.2, « Imputation »): each names the person of the
// session by her identifier, and the security key of the administrator
// that served by its identifier (SecurityKey.ID), when the computer
// requires one; nothing for either when there is none. Written as the
// key=value lines the copy for the MDM reads (internal/mdmjournal).

var (
	sessionPattern = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
	keyPattern     = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// Imputed sets session, which tells the person of the session at the time
// of an action, by her identifier, "" without; called under the lock of
// a, it takes none that may wait for it.
func (a *Admin) Imputed(session func() string) { a.session.Store(&session) }

// Imputation gives the fields an audit line of an action under the code
// names: the person of the session, and key, the security key of the
// administrator that served, or, empty, the one that opened the mode
// still open. Each one out of its pattern is left out.
func (a *Admin) Imputation(key string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.imputation(key)
}

// imputation is Imputation with a.mu held.
func (a *Admin) imputation(key string) string {
	if key == "" && a.f.Key != nil && a.state().Open {
		key = a.openKey
	}
	line := ""
	if f := a.session.Load(); f != nil {
		if person := (*f)(); sessionPattern.MatchString(person) {
			line += " session=" + person
		}
	}
	if keyPattern.MatchString(key) {
		line += " key=" + key
	}
	return line
}

// Audit writes the audit line kind of an action under the administrator
// code, imputed (Imputation).
func (a *Admin) Audit(kind, key string) { log.Print(kind + a.Imputation(key)) }

// audit is Audit with a.mu held.
func (a *Admin) audit(kind, key string) { log.Print(kind + a.imputation(key)) }
