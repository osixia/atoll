package policy

import (
	"fmt"
	"slices"
)

// ComputerLimit describes one bounded choice shared by local administration
// and signed computer configurations.
type ComputerLimit struct {
	Value   int   `json:"value"`
	Choices []int `json:"choices"`
}

var computerLimits = map[string]struct {
	fallback int
	choices  []int
	field    func(*Computer) **Setting[int]
}{
	"adminMinutes":        {15, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, func(p *Computer) **Setting[int] { return &p.AdminMinutes }},
	"portalMinutes":       {10, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, func(p *Computer) **Setting[int] { return &p.PortalMinutes }},
	"backupHours":         {24, []int{1, 3, 6, 12, 24}, func(p *Computer) **Setting[int] { return &p.BackupHours }},
	"updateDownloadMiB":   {2, []int{1, 2, 4, 8, 16, 32, 64, 0}, func(p *Computer) **Setting[int] { return &p.UpdateDownloadMiB }},
	"updateNoticeMinutes": {60, []int{5, 10, 15, 30, 45, 60}, func(p *Computer) **Setting[int] { return &p.UpdateNoticeMinutes }},
}

func (p *Computer) SetLimit(name string, value int) error {
	rule, ok := computerLimits[name]
	if !ok || !slices.Contains(rule.choices, value) {
		return fmt.Errorf("Cette valeur n’est pas proposée.")
	}
	*rule.field(p) = &Setting[int]{Value: value}
	return nil
}

func (p Computer) Limits() map[string]ComputerLimit {
	limits := make(map[string]ComputerLimit, len(computerLimits))
	for name, rule := range computerLimits {
		limits[name] = ComputerLimit{Value: p.limitValue(name), Choices: rule.choices}
	}
	return limits
}

func (p Computer) validateLimits() error {
	for name, rule := range computerLimits {
		if s := *rule.field(&p); s != nil && !slices.Contains(rule.choices, s.Value) {
			return fmt.Errorf("valeur invalide pour %s", name)
		}
	}
	return nil
}

func (p Computer) limitValue(name string) int {
	rule := computerLimits[name]
	if s := *rule.field(&p); s != nil && slices.Contains(rule.choices, s.Value) {
		return s.Value
	}
	return rule.fallback
}

func (p Computer) AdminDurationMinutes() int  { return p.limitValue("adminMinutes") }
func (p Computer) PortalDurationMinutes() int { return p.limitValue("portalMinutes") }
func (p Computer) BackupIntervalHours() int   { return p.limitValue("backupHours") }
func (p Computer) DownloadMiBPerSecond() int  { return p.limitValue("updateDownloadMiB") }
func (p Computer) DownloadNoticeMinutes() int { return p.limitValue("updateNoticeMinutes") }
