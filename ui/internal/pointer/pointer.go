// Package pointer holds the mouse settings: primary button, pointer speed,
// acceleration and scroll direction. The compositor applies them through
// libinput to the host and to every environment (ARCHITECTURE.md 10.5).
//
// The backend is labwc, the target compositor, whose configuration file
// receives the settings. Under another compositor, the settings are
// unavailable.
package pointer

import (
	"errors"
	"math"
	"sync"

	"github.com/osixia/atoll/ui/internal/labwc"
)

// Settings are the mouse settings. Speed goes from -1 (slow) to 1 (fast).
type Settings struct {
	LeftHanded    bool    `json:"leftHanded"`
	Speed         float64 `json:"speed"`
	Acceleration  bool    `json:"acceleration"`
	NaturalScroll bool    `json:"naturalScroll"`
}

// Defaults are the libinput defaults.
var Defaults = Settings{Acceleration: true}

// State is what the interface shows: the settings, or why they are not
// available.
type State struct {
	Settings
	Error string `json:"error"`
}

func (s Settings) valid() bool {
	return !math.IsNaN(s.Speed) && s.Speed >= -1 && s.Speed <= 1
}

// backend reads and applies the settings somewhere.
type backend interface {
	read() (Settings, error)
	write(Settings) error
}

// unavailable stands for a compositor other than labwc.
type unavailable struct{}

var errUnavailable = errors.New("Réglages de la souris disponibles seulement sous labwc.")

func (unavailable) read() (Settings, error) { return Defaults, errUnavailable }
func (unavailable) write(Settings) error    { return errUnavailable }

// Service reads and changes the settings.
type Service struct {
	mu      sync.Mutex
	backend backend
	state   State
	// saved is where the choice of the person is kept (saved.go), empty
	// outside labwc.
	saved string
	// keep, on our ISO, gives the choice to osixia-atoll-agent, which keeps it for
	// the computer, instead of saved (KeepWith).
	keep func(Settings) error
}

// KeepWith hands the choice to the computer, on our ISO: kept is what
// osixia-atoll-agent keeps, nil before a first choice; keep gives it each new
// choice. Outside labwc, nothing changes.
func (s *Service) KeepWith(kept *Settings, keep func(Settings) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saved == "" && s.keep == nil {
		return
	}
	s.saved, s.keep = "", keep
	if kept != nil && kept.valid() && s.state.Error == "" && *kept != s.state.Settings {
		_ = s.backend.write(*kept)
		s.state = s.load()
	}
}

// New chooses the backend: labwc when the interface runs in labwc with its
// configuration file.
func New(labwcConfig string) *Service {
	var b backend = unavailable{}
	saved := ""
	if labwcConfig != "" && labwc.Running() {
		b = &labwcFile{path: labwcConfig}
		saved = savedPath()
	}
	s := &Service{backend: b, saved: saved}
	s.state = s.load()
	// The working copy of labwc starts from the product's at each opening of
	// the session: the choice kept comes back.
	if kept, ok := readSaved(saved); ok && s.state.Error == "" && kept != s.state.Settings {
		_ = s.backend.write(kept)
		s.state = s.load()
	}
	return s
}

func (s *Service) load() State {
	settings, err := s.backend.read()
	if err != nil {
		return State{Settings: Defaults, Error: err.Error()}
	}
	return State{Settings: settings}
}

func (s *Service) Current() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Set applies all the settings, and keeps them for the next openings of the
// session.
func (s *Service) Set(settings Settings) error {
	if !settings.valid() {
		return errors.New("Vitesse du pointeur hors limites.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.backend.write(settings)
	s.state = s.load()
	if err != nil {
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
