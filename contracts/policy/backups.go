package policy

import "errors"

// MaxAutomaticBackups bounds the automatic points an islet keeps.
const MaxAutomaticBackups = 20

// AutomaticBackups is whether an islet saves itself when it closes, at most
// once a day, and how many of these points it keeps, the oldest going by
// themselves (ARCHITECTURE.md 11.2.5): the choice of the person, and what
// applies. The policy gives each on its own (AutomaticBackups,
// AutomaticBackupsKept).
type AutomaticBackups struct {
	Enabled bool `json:"enabled"`
	Keep    int  `json:"keep"`
}

// DefaultAutomaticBackups is what an islet does when neither the policy nor
// the person chose.
var DefaultAutomaticBackups = AutomaticBackups{Enabled: true, Keep: 5}

// ValidateBackupsKept bounds the number of points kept.
func ValidateBackupsKept(keep int) error {
	if keep < 1 || keep > MaxAutomaticBackups {
		return errors.New("nombre de sauvegardes automatiques invalide")
	}
	return nil
}

// Validate bounds the number of points kept.
func (b AutomaticBackups) Validate() error { return ValidateBackupsKept(b.Keep) }

// BackupsImposed tells which part of the automatic backups the person may
// not change.
type BackupsImposed struct {
	Enabled bool `json:"enabled"`
	Keep    bool `json:"keep"`
}

// AutomaticBackupsOf gives the automatic backups of the islet i (IsletOf),
// chosen those of the person and whether she chose them, each part on its
// own: what the policy imposes on this instance, else on the whole
// computer; else her choice; else what it proposes for this instance, else
// for the whole computer; else the default. imposed tells which part she
// may not change.
func (p Policy) AutomaticBackupsOf(i Islet, chosen AutomaticBackups, ok bool) (b AutomaticBackups, imposed BackupsImposed) {
	b.Enabled, imposed.Enabled = backupPart(i.AutomaticBackups, fold(p.AutomaticBackups, p.Imposed), chosen.Enabled, ok, DefaultAutomaticBackups.Enabled)
	b.Keep, imposed.Keep = backupPart(i.AutomaticBackupsKept, fold(p.AutomaticBackupsKept, p.Imposed), chosen.Keep, ok, DefaultAutomaticBackups.Keep)
	return b, imposed
}

func backupPart[T any](islet, computer *Setting[T], chosen T, ok bool, fallback T) (T, bool) {
	switch {
	case islet != nil && islet.Imposed:
		return islet.Value, true
	case computer != nil && computer.Imposed:
		return computer.Value, true
	case ok:
		return chosen, false
	case islet != nil:
		return islet.Value, false
	case computer != nil:
		return computer.Value, false
	}
	return fallback, false
}
