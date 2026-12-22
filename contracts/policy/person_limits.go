package policy

// personLimits are the bounded settings of the policy of a person
// (ARCHITECTURE.md 8.1): the delay of the page of a captive portal
// (ARCHITECTURE.md 9.4) and the fewest hours between two automatic backups
// of the same islet (ARCHITECTURE.md 11.1). The person never chooses them:
// the administrator or the MDM gives them, proposed or imposed alike.
var personLimits = limitRules[Policy]{
	"portalMinutes": {10, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, func(p *Policy) **Setting[int] { return &p.PortalMinutes }},
	"backupHours":   {24, []int{1, 3, 6, 12, 24}, func(p *Policy) **Setting[int] { return &p.BackupHours }},
}

// SetLimit writes, imposed, the value of the bounded setting name, refused
// out of its choices.
func (p *Policy) SetLimit(name string, value int) error {
	return personLimits.set(p, name, value, true)
}

// Limits are the bounded settings of the person, with their choices.
func (p Policy) Limits() map[string]Limit { return personLimits.all(p) }

func (p Policy) validateLimits() error { return personLimits.validate(p) }

// PortalDurationMinutes is how long the page of a captive portal stays
// open at most, counted from its opening.
func (p Policy) PortalDurationMinutes() int { return personLimits.value(p, "portalMinutes") }

// BackupIntervalHours are the fewest hours between two automatic backups
// of the same islet of the person.
func (p Policy) BackupIntervalHours() int { return personLimits.value(p, "backupHours") }

// SystemKeyAllowed tells whether the person may copy a public release of
// the system on a key, never whether one is imported (ARCHITECTURE.md
// 13.3); absent, allowed.
func (p Policy) SystemKeyAllowed() bool {
	return p.PrepareUpdateKey == nil || p.PrepareUpdateKey.Value
}
