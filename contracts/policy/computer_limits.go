package policy

import (
	"errors"
	"fmt"
	"slices"
)

// Limit describes one bounded choice shared by local administration and
// the signed documents: its value in force and the choices allowed.
type Limit struct {
	Value   int   `json:"value"`
	Choices []int `json:"choices"`
}

// limitRule is a bounded setting of a document D: its value without one,
// its choices and where D keeps it.
type limitRule[D any] struct {
	fallback int
	choices  []int
	field    func(*D) **Setting[int]
}

type limitRules[D any] map[string]limitRule[D]

var errLimitChoice = errors.New("Cette valeur n’est pas proposée.")

// set writes value, refused when it is not one of the choices of name.
func (r limitRules[D]) set(d *D, name string, value int, imposed bool) error {
	rule, ok := r[name]
	if !ok || !slices.Contains(rule.choices, value) {
		return errLimitChoice
	}
	*rule.field(d) = &Setting[int]{Value: value, Imposed: imposed}
	return nil
}

func (r limitRules[D]) all(d D) map[string]Limit {
	limits := make(map[string]Limit, len(r))
	for name, rule := range r {
		limits[name] = Limit{Value: r.value(d, name), Choices: rule.choices}
	}
	return limits
}

func (r limitRules[D]) validate(d D) error {
	for name, rule := range r {
		if s := *rule.field(&d); s != nil && !slices.Contains(rule.choices, s.Value) {
			return fmt.Errorf("valeur invalide pour %s", name)
		}
	}
	return nil
}

func (r limitRules[D]) value(d D, name string) int {
	rule := r[name]
	if s := *rule.field(&d); s != nil && slices.Contains(rule.choices, s.Value) {
		return s.Value
	}
	return rule.fallback
}

// computerLimits are those of the configuration of the computer, the same
// for every person.
var computerLimits = limitRules[Computer]{
	"adminMinutes":        {15, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, func(p *Computer) **Setting[int] { return &p.AdminMinutes }},
	"updateDownloadMiB":   {2, []int{1, 2, 4, 8, 16, 32, 64, 0}, func(p *Computer) **Setting[int] { return &p.UpdateDownloadMiB }},
	"updateNoticeMinutes": {60, []int{5, 10, 15, 30, 45, 60}, func(p *Computer) **Setting[int] { return &p.UpdateNoticeMinutes }},
}

func (p *Computer) SetLimit(name string, value int) error {
	return computerLimits.set(p, name, value, false)
}

func (p Computer) Limits() map[string]Limit { return computerLimits.all(p) }

func (p Computer) validateLimits() error { return computerLimits.validate(p) }

func (p Computer) AdminDurationMinutes() int  { return computerLimits.value(p, "adminMinutes") }
func (p Computer) DownloadMiBPerSecond() int  { return computerLimits.value(p, "updateDownloadMiB") }
func (p Computer) DownloadNoticeMinutes() int { return computerLimits.value(p, "updateNoticeMinutes") }
