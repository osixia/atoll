// Package keyboard holds the keyboard settings: layout, key repeat and, when
// the station has one, the backlight (ARCHITECTURE.md 10.6). The compositor
// applies the layout and the repeat to the host; the environments keep their
// own layout.
//
// As for the mouse, the backend is labwc, the target compositor, whose
// configuration receives the settings. Under another compositor, the
// settings are unavailable. The backlight goes through UPower.
package keyboard

import (
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/osixia/atoll/ui/internal/labwc"
)

// Settings are the keyboard settings. Layout is an XKB layout, with its
// variant after a "+" as GNOME writes it ("fr", "fr+bepo"). Delay is the
// wait before a held key repeats, in milliseconds; Rate the repeats per
// second.
type Settings struct {
	Layout string `json:"layout"`
	Repeat bool   `json:"repeat"`
	Delay  int    `json:"delay"`
	Rate   int    `json:"rate"`
}

// Defaults are the labwc defaults, with the French layout.
var Defaults = Settings{Layout: "fr", Repeat: true, Delay: 600, Rate: 25}

// Limits of the repeat settings.
const (
	MinDelay, MaxDelay = 150, 2000
	MinRate, MaxRate   = 5, 60
)

// Layout is a layout the interface offers.
type Layout struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Layouts are the layouts offered, French ones first.
var Layouts = []Layout{
	{"fr", "Français (AZERTY)"},
	{"fr+oss", "Français (variante)"},
	{"fr+latin9", "Français (ancienne variante)"},
	{"fr+afnor", "Français (AZERTY AFNOR)"},
	{"fr+bepo", "Français (BÉPO)"},
	{"be", "Belge"},
	{"ch+fr", "Suisse romand"},
	{"ca", "Français (Canada)"},
	{"us", "Anglais (États-Unis)"},
	{"us+intl", "Anglais (États-Unis, international)"},
	{"gb", "Anglais (Royaume-Uni)"},
	{"de", "Allemand"},
	{"es", "Espagnol"},
	{"it", "Italien"},
}

// Backlight is the keyboard backlight: Level goes from 0 (off) to Max.
type Backlight struct {
	Present bool `json:"present"`
	Level   int  `json:"level"`
	Max     int  `json:"max"`
}

// State is what the interface shows: the settings, or why they are not
// available, and the layouts to choose from.
type State struct {
	Settings
	Error     string    `json:"error"`
	Layouts   []Layout  `json:"layouts"`
	Backlight Backlight `json:"backlight"`
}

// split turns "fr+bepo" into the XKB layout and variant.
func split(layout string) (string, string) {
	l, v, _ := strings.Cut(layout, "+")
	return l, v
}

func join(layout, variant string) string {
	if variant == "" {
		return layout
	}
	return layout + "+" + variant
}

// backend reads and applies the layout and the repeat somewhere.
type backend interface {
	read() (Settings, error)
	write(Settings) error
}

// unavailable stands for a compositor other than labwc.
type unavailable struct{}

var errUnavailable = errors.New("Réglages du clavier disponibles seulement sous labwc.")

func (unavailable) read() (Settings, error) { return Defaults, errUnavailable }
func (unavailable) write(Settings) error    { return errUnavailable }

// light reads and changes the backlight.
type light interface {
	read() (Backlight, error)
	set(level int) error
}

// Service reads and changes the settings.
type Service struct {
	mu      sync.Mutex
	backend backend
	light   light
	state   State
	// saved is where the choice of the person is kept (saved.go), empty
	// outside labwc.
	saved string
	// keep, on our ISO, gives the choice to osixia-atoll-agent, which keeps it for
	// the computer, instead of saved (KeepWith).
	keep func(Settings) error
	// follow is told the layout in force at each change (Follow).
	follow func(layout string)
}

// Follow tells follow the layout in force, at once and at each change, as
// the islets apply it (ARCHITECTURE.md 10.6). It must not call s.
func (s *Service) Follow(follow func(layout string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.follow = follow
	follow(s.state.Layout)
}

// changed tells follow the layout now in force. Called with s.mu held.
func (s *Service) changed() {
	if s.follow != nil {
		s.follow(s.state.Layout)
	}
}

// KeepWith hands the choice to the computer, on our ISO: kept is what
// osixia-atoll-agent keeps, nil before a first choice, then the layout of the
// computer; keep gives it each new choice. Outside labwc, nothing changes.
func (s *Service) KeepWith(kept *Settings, keep func(Settings) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saved == "" && s.keep == nil {
		return
	}
	s.saved, s.keep = "", keep
	if kept != nil && wellFormed(kept.Layout) && repeatValid(*kept) {
		s.restore(*kept, true)
	} else {
		s.restore(Settings{}, false)
	}
}

// New chooses the backends: labwc when the interface runs in labwc with its
// configuration file; UPower for the backlight.
func New(labwcConfig string) *Service {
	s := &Service{backend: unavailable{}, light: upower{}}
	if labwcConfig != "" && labwc.Running() {
		s.backend = &labwcFiles{rc: labwcConfig}
		s.saved = savedPath()
	}
	s.state = s.load()
	if s.saved != "" {
		s.restore(readSaved(s.saved))
	}
	return s
}

// restore applies, at the start, the choice kept, or without one the layout
// of the computer: the working copy of labwc starts from the product's at
// each opening of the session.
func (s *Service) restore(kept Settings, ok bool) {
	if s.state.Error != "" {
		return
	}
	want := s.state.Settings
	if ok {
		want = kept
	} else if layout, found := systemLayout(); found {
		want.Layout = layout
	}
	if want == s.state.Settings {
		return
	}
	_ = s.backend.write(want)
	s.state = s.load()
	s.changed()
}

func (s *Service) load() State {
	st := State{Settings: Defaults, Layouts: Layouts}
	settings, err := s.backend.read()
	if err != nil {
		st.Error = err.Error()
	} else {
		st.Settings = settings
	}
	// An unknown layout set elsewhere stays offered, under its XKB name.
	if !slices.ContainsFunc(Layouts, func(l Layout) bool { return l.ID == st.Layout }) {
		st.Layouts = append(slices.Clone(Layouts), Layout{ID: st.Layout, Name: st.Layout})
	}
	// A station without backlight, or without UPower, shows none.
	st.Backlight, _ = s.light.read()
	return st
}

func (s *Service) Current() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Service) valid(settings Settings) error {
	if settings.Layout != s.state.Layout && !slices.ContainsFunc(Layouts, func(l Layout) bool { return l.ID == settings.Layout }) {
		return errors.New("Disposition du clavier inconnue.")
	}
	if !repeatValid(settings) {
		return errors.New("Répétition des touches hors limites.")
	}
	return nil
}

func repeatValid(s Settings) bool {
	return s.Delay >= MinDelay && s.Delay <= MaxDelay && s.Rate >= MinRate && s.Rate <= MaxRate
}

// Set applies the layout and the repeat, and keeps them for the next
// openings of the session.
func (s *Service) Set(settings Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.valid(settings); err != nil {
		return err
	}
	err := s.backend.write(settings)
	s.state = s.load()
	s.changed()
	if err != nil || !wellFormed(settings.Layout) {
		return err
	}
	if s.keep != nil {
		return s.keep(settings)
	}
	if err := writeSaved(s.saved, settings); err != nil {
		return errors.New("Réglages appliqués, mais ils n’ont pas pu être gardés pour la prochaine fois.")
	}
	return nil
}

// SetBacklight changes the backlight level.
func (s *Service) SetBacklight(level int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.state.Backlight.Present {
		return errors.New("Ce clavier n’a pas de rétroéclairage réglable.")
	}
	if level < 0 || level > s.state.Backlight.Max {
		return errors.New("Rétroéclairage hors limites.")
	}
	err := s.light.set(level)
	s.state = s.load()
	return err
}

// SetLayout applies any well-formed XKB layout, the repeat as it is,
// without keeping it: the window of the installation of our ISO, which
// offers more layouts than the interface and keeps nothing; the installer
// gives the one chosen to the installed system.
func (s *Service) SetLayout(layout string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !wellFormed(layout) {
		return errors.New("Disposition du clavier inconnue.")
	}
	settings := s.state.Settings
	settings.Layout = layout
	err := s.backend.write(settings)
	s.state = s.load()
	s.changed()
	return err
}
