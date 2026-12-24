// Package preferences keeps the interface preferences of the session account,
// such as the waves, in a small file under its configuration directory.
package preferences

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/personprefs"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/personal"
)

// Audio is the sound of the host an environment gets: its output to the
// speakers and its input from the microphone (ARCHITECTURE.md 10.1).
type Audio struct {
	Output bool `json:"output"`
	Input  bool `json:"input"`
}

// Peripherals are the buses an environment may receive devices from, within
// the policy (ARCHITECTURE.md 10.4), as osixia-atoll-agent keeps them.
type Peripherals struct {
	USB       bool `json:"usb"`
	Bluetooth bool `json:"bluetooth"`
}

type values struct {
	// Chosen are the settings of the appearance the person chose herself
	// (Chosen): until then, what the policy proposes applies.
	Chosen            []string `json:"chosen,omitempty"`
	BatteryPercentage bool     `json:"batteryPercentage,omitempty"`
	// AskDevices: a device that appears waits for the person's choice
	// (AskDevices).
	AskDevices bool `json:"askDevices,omitempty"`
	// Airplane is the airplane mode (airplane.go).
	Airplane Airplane `json:"airplane"`
	// WavesStill and WavesHidden tell how the waves show (Waves).
	WavesStill  bool `json:"wavesStill,omitempty"`
	WavesHidden bool `json:"wavesHidden,omitempty"`
	// Background is the version of the picture behind the waves (Background).
	Background int64 `json:"background,omitempty"`
	// HomeCards is the look of the cards of the home page (HomeCards).
	HomeCards HomeCards `json:"homeCards,omitempty"`
	// ScreenReader makes the interface say what has the focus (ScreenReader).
	ScreenReader bool `json:"screenReader,omitempty"`
	// StartupSoundOff silences the sound signature played when Osixia
	// Atoll is ready (StartupSound): on by default, for whoever does not see
	// the screen.
	StartupSoundOff bool `json:"startupSoundOff,omitempty"`
	// VoiceSpeed is how fast the screen reader speaks, in percent of the
	// natural pace of its voice (VoiceSpeed); 0 is the default.
	VoiceSpeed int `json:"voiceSpeed,omitempty"`
	// HighContrast darkens the secondary texts and draws the edges and the
	// focus plainly, in both themes (HighContrast).
	HighContrast bool      `json:"highContrast,omitempty"`
	HomeOrder    HomeOrder `json:"homeOrder"`
	// EnvironmentScreens gives the host screens chosen for each environment,
	// by identifier, its primary screen first (ARCHITECTURE.md 10.2): each
	// by its key (display.Key), else by its connector.
	EnvironmentScreens map[string][]string `json:"environmentScreens,omitempty"`
	// PrimaryScreen is the key of the screen chosen as the primary screen of
	// the computer (display.Key), empty for the built-in one, else the
	// leftmost (bar.Screens).
	PrimaryScreen string `json:"primaryScreen,omitempty"`
	// EnvironmentAudio gives the sound of the host each environment gets, by
	// identifier; an environment absent gets all of it.
	EnvironmentAudio map[string]Audio `json:"environmentAudio,omitempty"`
	// EnvironmentBackups gives the automatic backups chosen for each islet,
	// by identifier (backups.go).
	EnvironmentBackups map[string]policy.AutomaticBackups `json:"environmentBackups,omitempty"`
	// EnvironmentResources gives, by identifier, the memory and the processors
	// chosen on this computer for each environment (resources.go).
	EnvironmentResources map[string]Resources `json:"environmentResources,omitempty"`
	// EnvironmentColors gives the colour the user chose for each environment,
	// by identifier, over that of the catalog.
	EnvironmentColors map[string]string `json:"environmentColors,omitempty"`
	// EnvironmentIcons gives the chosen icon keys, by environment identifier.
	EnvironmentIcons map[string]string `json:"environmentIcons,omitempty"`
	// EnvironmentNetwork tells, by identifier, whether each environment has
	// its network; an environment absent has it, within the policy
	// (ARCHITECTURE.md 9).
	EnvironmentNetwork map[string]bool `json:"environmentNetwork,omitempty"`
	// EnvironmentMultiScreen tells, by identifier, whether each environment
	// may show on several screens; an environment absent may, within the
	// screens its VM has.
	EnvironmentMultiScreen map[string]bool `json:"environmentMultiScreen,omitempty"`
	// EnvironmentBackground tells, by identifier, whether each environment
	// keeps running once no screen shows it, within the policy
	// (ARCHITECTURE.md 10.2); an environment absent pauses.
	EnvironmentBackground map[string]bool `json:"environmentBackground,omitempty"`
	// EnvironmentVirtualization tells, by identifier, whether each
	// environment may start its own VMs, within the policy (ARCHITECTURE.md
	// 8.5); an environment absent has no choice made.
	EnvironmentVirtualization map[string]bool `json:"environmentVirtualization,omitempty"`
	EnvironmentGraphics3D     map[string]bool `json:"environmentGraphics3d,omitempty"`
	// EnvironmentSecureBoot tells, by identifier, whether each Linux
	// environment starts under Secure Boot, within the policy
	// (ARCHITECTURE.md 8.5, 11.1); an environment absent has no choice made.
	EnvironmentSecureBoot map[string]bool `json:"environmentSecureBoot,omitempty"`
	// EnvironmentGroups gives the archipelago of each environment, by
	// identifier (policy.ValidArchipelago); an environment absent is in "1".
	EnvironmentGroups map[string]string `json:"environmentArchipelagos,omitempty"`
	// GroupReleases gives, by group, what happens to its environments in
	// memory when one of another group starts: stop, standby or none; an
	// absent group goes to standby.
	GroupReleases map[string]string `json:"archipelagoReleases,omitempty"`
	// GroupNames gives the name the user chose for each group; a group absent
	// is named after its identifier.
	GroupNames map[string]string `json:"archipelagoNames,omitempty"`
	// Shown lists the environments the user last left shown, by identifier,
	// which open again at startup (ARCHITECTURE.md 10.2).
	Shown []string `json:"shown,omitempty"`
	// DefaultIslet is the islet by default the person chose, by identifier,
	// empty for none (desktop screens_auto.go).
	DefaultIslet string `json:"defaultIslet,omitempty"`
	// DeviceLast gives, by the identity a device declares ("usb:…",
	// "bluetooth:…"), the islet it last served, by identifier, never by its
	// name, which changes: it goes back there when it comes back, after a
	// restart too (ARCHITECTURE.md 10.4).
	DeviceLast map[string]string `json:"deviceLast,omitempty"`
}

// Store holds the preferences in memory and saves each change to path. An
// empty path keeps them in memory only. Its writes pass by the door on the
// space of the person, outside mu: a write that waits never holds a reader
// (save).
type Store struct {
	mu     sync.Mutex
	path   string
	values values
	// version counts the changes saved, under mu; file writes them.
	version uint64
	file    *personal.Kept
}

// DefaultPath is preferences.json in the space of the person
// (ARCHITECTURE.md 2.1).
func DefaultPath() string {
	return filepath.Join(personal.Space(), personprefs.File)
}

// Load reads the preferences from path. A missing, unreadable or invalid file
// gives the defaults: a preference must never prevent the interface from
// starting; nor does the space set aside while the computer is locked.
func Load(path string) *Store {
	s := &Store{path: path, values: values{}}
	if path == "" {
		return s
	}
	leave, err := personal.Use()
	if err != nil {
		return s
	}
	data, err := os.ReadFile(path)
	leave()
	if err != nil {
		return s
	}
	var v values
	if json.Unmarshal(data, &v) == nil {
		s.values.BatteryPercentage = v.BatteryPercentage
		s.values.AskDevices = v.AskDevices
		s.values.Airplane = v.Airplane
		s.values.WavesStill, s.values.WavesHidden = v.WavesStill, v.WavesHidden
		if v.HomeCards == CardsAtoll || v.HomeCards == CardsSober {
			s.values.HomeCards = v.HomeCards
		}
		if v.Background > 0 {
			s.values.Background = v.Background
		}
		s.values.HighContrast = v.HighContrast
		s.values.ScreenReader = v.ScreenReader
		s.values.StartupSoundOff = v.StartupSoundOff
		if ValidVoiceSpeed(v.VoiceSpeed) {
			s.values.VoiceSpeed = v.VoiceSpeed
		}
		for _, key := range v.Chosen {
			if slices.Contains(appearanceKeys, key) && !slices.Contains(s.values.Chosen, key) {
				s.values.Chosen = append(s.values.Chosen, key)
			}
		}
		if validHomeOrder(v.HomeOrder) {
			s.values.HomeOrder = cloneHomeOrder(v.HomeOrder)
		}
		for id, c := range v.EnvironmentColors {
			if id != "" && len(id) <= 64 && len(c) == 7 && len(s.values.EnvironmentColors) < 16 {
				if s.values.EnvironmentColors == nil {
					s.values.EnvironmentColors = map[string]string{}
				}
				s.values.EnvironmentColors[id] = c
			}
		}
		for id, icon := range v.EnvironmentIcons {
			if id != "" && len(id) <= 64 && environments.ValidIcon(icon) && len(s.values.EnvironmentIcons) < 16 {
				if s.values.EnvironmentIcons == nil {
					s.values.EnvironmentIcons = map[string]string{}
				}
				s.values.EnvironmentIcons[id] = icon
			}
		}
		for g, n := range v.GroupNames {
			if policy.ValidArchipelago(g) && validGroupName(n) && len(s.values.GroupNames) < policy.MaxArchipelagos {
				if s.values.GroupNames == nil {
					s.values.GroupNames = map[string]string{}
				}
				s.values.GroupNames[g] = n
			}
		}
		for g, r := range v.GroupReleases {
			if policy.ValidArchipelago(g) && validRelease(r) && len(s.values.GroupReleases) < policy.MaxArchipelagos {
				if s.values.GroupReleases == nil {
					s.values.GroupReleases = map[string]string{}
				}
				s.values.GroupReleases[g] = r
			}
		}
		for identity, env := range v.DeviceLast {
			if validDeviceLast(identity, env) && len(s.values.DeviceLast) < maxDeviceLast {
				if s.values.DeviceLast == nil {
					s.values.DeviceLast = map[string]string{}
				}
				s.values.DeviceLast[identity] = env
			}
		}
		for id, g := range v.EnvironmentGroups {
			if id != "" && len(id) <= 64 && policy.ValidArchipelago(g) && len(s.values.EnvironmentGroups) < policy.MaxArchipelagos {
				if s.values.EnvironmentGroups == nil {
					s.values.EnvironmentGroups = map[string]string{}
				}
				s.values.EnvironmentGroups[id] = g
			}
		}
		for id, on := range v.EnvironmentNetwork {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentNetwork) < 16 {
				if s.values.EnvironmentNetwork == nil {
					s.values.EnvironmentNetwork = map[string]bool{}
				}
				s.values.EnvironmentNetwork[id] = on
			}
		}
		for id, on := range v.EnvironmentMultiScreen {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentMultiScreen) < 16 {
				if s.values.EnvironmentMultiScreen == nil {
					s.values.EnvironmentMultiScreen = map[string]bool{}
				}
				s.values.EnvironmentMultiScreen[id] = on
			}
		}
		for id, on := range v.EnvironmentBackground {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentBackground) < 64 {
				if s.values.EnvironmentBackground == nil {
					s.values.EnvironmentBackground = map[string]bool{}
				}
				s.values.EnvironmentBackground[id] = on
			}
		}
		for id, on := range v.EnvironmentVirtualization {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentVirtualization) < 64 {
				if s.values.EnvironmentVirtualization == nil {
					s.values.EnvironmentVirtualization = map[string]bool{}
				}
				s.values.EnvironmentVirtualization[id] = on
			}
		}
		for id, on := range v.EnvironmentSecureBoot {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentSecureBoot) < 64 {
				if s.values.EnvironmentSecureBoot == nil {
					s.values.EnvironmentSecureBoot = map[string]bool{}
				}
				s.values.EnvironmentSecureBoot[id] = on
			}
		}
		for id, on := range v.EnvironmentGraphics3D {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentGraphics3D) < 64 {
				if s.values.EnvironmentGraphics3D == nil {
					s.values.EnvironmentGraphics3D = map[string]bool{}
				}
				s.values.EnvironmentGraphics3D[id] = on
			}
		}
		for id, b := range v.EnvironmentBackups {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentBackups) < 64 && b.Validate() == nil {
				if s.values.EnvironmentBackups == nil {
					s.values.EnvironmentBackups = map[string]policy.AutomaticBackups{}
				}
				s.values.EnvironmentBackups[id] = b
			}
		}
		for id, r := range v.EnvironmentResources {
			if r != (Resources{}) && r.validate(id) == nil && len(s.values.EnvironmentResources) < 64 {
				if s.values.EnvironmentResources == nil {
					s.values.EnvironmentResources = map[string]Resources{}
				}
				s.values.EnvironmentResources[id] = r
			}
		}
		for id, a := range v.EnvironmentAudio {
			if id != "" && len(id) <= 64 && len(s.values.EnvironmentAudio) < 16 {
				if s.values.EnvironmentAudio == nil {
					s.values.EnvironmentAudio = map[string]Audio{}
				}
				s.values.EnvironmentAudio[id] = a
			}
		}
		for id, outputs := range v.EnvironmentScreens {
			if validScreens(id, outputs) && len(s.values.EnvironmentScreens) < 16 {
				if s.values.EnvironmentScreens == nil {
					s.values.EnvironmentScreens = map[string][]string{}
				}
				s.values.EnvironmentScreens[id] = outputs
			}
		}
		if key := v.PrimaryScreen; len(key) <= 256 {
			s.values.PrimaryScreen = key
		}
		if id := v.DefaultIslet; len(id) <= 64 {
			s.values.DefaultIslet = id
		}
		for _, id := range v.Shown {
			if id != "" && len(id) <= 64 && !slices.Contains(s.values.Shown, id) && len(s.values.Shown) < 16 {
				s.values.Shown = append(s.values.Shown, id)
			}
		}
	}
	return s
}

// HighContrast tells whether the windows of Osixia Atoll show in high
// contrast: a comfort of the person, which no policy sets, as the theme.
func (s *Store) HighContrast() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.HighContrast
}

// SetHighContrast changes and saves the high contrast. The change is kept
// in memory even when it cannot be saved.
func (s *Store) SetHighContrast(on bool) error {
	return s.setChosen(ChosenHighContrast, func(v *values) { v.HighContrast = on },
		"Le contraste est appliqué mais n’a pas pu être enregistré.")
}

// ScreenReader tells whether the interface says what has the focus, for
// whoever does not see the screen: a choice of the person, unless the policy
// imposes it (desktop accessibility.go).
func (s *Store) ScreenReader() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.ScreenReader
}

// SetScreenReader changes and saves the screen reader. The change is kept in
// memory even when it cannot be saved.
func (s *Store) SetScreenReader(on bool) error {
	return s.setChosen(ChosenScreenReader, func(v *values) { v.ScreenReader = on },
		"Le lecteur d’écran est appliqué mais n’a pas pu être enregistré.")
}

// StartupSound tells whether the sound signature plays at the start.
func (s *Store) StartupSound() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.values.StartupSoundOff
}

func (s *Store) SetStartupSound(on bool) error {
	return s.setChosen(ChosenStartupSound, func(v *values) { v.StartupSoundOff = !on },
		"Le son au démarrage est appliqué mais n’a pas pu être enregistré.")
}

// The speeds of the voice of the screen reader, in percent of its natural
// pace: from a little slower to twice as fast, by steps of ten, as the
// policy knows them.
const (
	MinVoiceSpeed     = policy.MinVoiceSpeed
	MaxVoiceSpeed     = policy.MaxVoiceSpeed
	DefaultVoiceSpeed = policy.DefaultVoiceSpeed
)

// ValidVoiceSpeed tells whether speed is one of the speeds offered.
func ValidVoiceSpeed(speed int) bool { return policy.ValidVoiceSpeed(speed) }

// VoiceSpeed tells how fast the screen reader speaks, in percent.
func (s *Store) VoiceSpeed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.VoiceSpeed == 0 {
		return DefaultVoiceSpeed
	}
	return s.values.VoiceSpeed
}

// SetVoiceSpeed changes and saves the speed of the voice. The change is kept
// in memory even when it cannot be saved.
func (s *Store) SetVoiceSpeed(speed int) error {
	if !ValidVoiceSpeed(speed) {
		return errors.New("Cette vitesse n’est pas proposée.")
	}
	return s.setChosen(ChosenVoiceSpeed, func(v *values) { v.VoiceSpeed = speed },
		"La vitesse est appliquée mais n’a pas pu être enregistrée.")
}

// setChosen changes a setting the policy may propose, and keeps that the
// person chose it, even the value proposed: the proposal no longer applies
// to it. Saved only when something changed.
func (s *Store) setChosen(key string, change func(*values), failure string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.values
	before.Chosen = slices.Clone(s.values.Chosen)
	change(&s.values)
	s.choose(key)
	if reflect.DeepEqual(before, s.values) {
		return nil
	}
	if err := s.save(); err != nil {
		return errors.New(failure)
	}
	return nil
}

// EnvironmentScreens returns the screens chosen for each environment, by
// identifier, its primary screen first.
func (s *Store) EnvironmentScreens() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	screens := map[string][]string{}
	for id, outputs := range s.values.EnvironmentScreens {
		screens[id] = slices.Clone(outputs)
	}
	return screens
}

// PrimaryScreen returns the key of the screen chosen as the primary one,
// empty when none is.
func (s *Store) PrimaryScreen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.PrimaryScreen
}

// SetPrimaryScreen changes and saves the primary screen, by its key; the
// change is kept in memory even when it cannot be saved.
func (s *Store) SetPrimaryScreen(key string) error {
	if len(key) > 256 {
		return errors.New("Écran inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.PrimaryScreen == key {
		return nil
	}
	s.values.PrimaryScreen = key
	if err := s.save(); err != nil {
		return errors.New("L’écran principal est choisi mais n’a pas pu être enregistré.")
	}
	return nil
}

// Shown returns the environments the user last left shown.
func (s *Store) Shown() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.values.Shown)
}

// SetShown saves the environments shown, when they change.
func (s *Store) SetShown(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Equal(s.values.Shown, ids) {
		return nil
	}
	s.values.Shown = slices.Clone(ids)
	return s.save()
}

// SetEnvironmentScreens changes and saves the screens of an environment, its
// primary screen first; the change is kept in memory even when it cannot be
// saved.
func (s *Store) SetEnvironmentScreens(id string, outputs []string) error {
	if !validScreens(id, outputs) {
		return errors.New("Écrans inconnus.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentScreens == nil {
		s.values.EnvironmentScreens = map[string][]string{}
	}
	s.values.EnvironmentScreens[id] = slices.Clone(outputs)
	if err := s.save(); err != nil {
		return errors.New("Les écrans sont choisis mais n’ont pas pu être enregistrés.")
	}
	return nil
}

// EnvironmentAudio returns the sound of the host an environment gets: all of
// it unless chosen otherwise.
func (s *Store) EnvironmentAudio(id string) Audio {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.values.EnvironmentAudio[id]; ok {
		return a
	}
	return Audio{Output: true, Input: true}
}

// SetEnvironmentAudio changes and saves the sound of the host an environment
// gets; the change is kept in memory even when it cannot be saved.
func (s *Store) SetEnvironmentAudio(id string, a Audio) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentAudio == nil {
		s.values.EnvironmentAudio = map[string]Audio{}
	}
	s.values.EnvironmentAudio[id] = a
	if err := s.save(); err != nil {
		return errors.New("Le son est choisi mais n’a pas pu être enregistré.")
	}
	return nil
}

// EnvironmentBackground tells whether the person chose to keep an
// environment running once no screen shows it, and whether she chose.
func (s *Store) EnvironmentBackground(id string) (on, chosen bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	on, chosen = s.values.EnvironmentBackground[id]
	return on, chosen
}

// SetEnvironmentBackground changes and saves whether an environment keeps
// running once no screen shows it; kept in memory even when it cannot be
// saved.
func (s *Store) SetEnvironmentBackground(id string, on bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentBackground == nil {
		s.values.EnvironmentBackground = map[string]bool{}
	}
	s.values.EnvironmentBackground[id] = on
	if err := s.save(); err != nil {
		return errors.New("Le choix est fait mais n’a pas pu être enregistré.")
	}
	return nil
}

// EnvironmentVirtualization tells whether the person chose to let an
// environment start its own VMs, and whether she chose.
func (s *Store) EnvironmentVirtualization(id string) (on, chosen bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	on, chosen = s.values.EnvironmentVirtualization[id]
	return on, chosen
}

// EnvironmentSecureBoot tells whether the person chose to start an
// environment under Secure Boot, and whether she chose.
func (s *Store) EnvironmentSecureBoot(id string) (on, chosen bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	on, chosen = s.values.EnvironmentSecureBoot[id]
	return on, chosen
}

// SetEnvironmentSecureBoot changes and saves whether an environment starts
// under Secure Boot; kept in memory even when it cannot be saved.
func (s *Store) SetEnvironmentSecureBoot(id string, on bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentSecureBoot == nil {
		s.values.EnvironmentSecureBoot = map[string]bool{}
	}
	s.values.EnvironmentSecureBoot[id] = on
	if err := s.save(); err != nil {
		return errors.New("Le choix est fait mais n’a pas pu être enregistré.")
	}
	return nil
}

// EnvironmentGraphics3D tells whether the person chose to start an
// environment with 3D acceleration, and whether she chose.
func (s *Store) EnvironmentGraphics3D(id string) (on, chosen bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	on, chosen = s.values.EnvironmentGraphics3D[id]
	return on, chosen
}

// SetEnvironmentGraphics3D changes and saves whether an environment starts
// with 3D acceleration; kept in memory even when it cannot be saved.
func (s *Store) SetEnvironmentGraphics3D(id string, on bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentGraphics3D == nil {
		s.values.EnvironmentGraphics3D = map[string]bool{}
	}
	s.values.EnvironmentGraphics3D[id] = on
	if err := s.save(); err != nil {
		return errors.New("Le choix est fait mais n’a pas pu être enregistré.")
	}
	return nil
}

// SetEnvironmentVirtualization changes and saves whether an environment may
// start its own VMs; kept in memory even when it cannot be saved.
func (s *Store) SetEnvironmentVirtualization(id string, on bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentVirtualization == nil {
		s.values.EnvironmentVirtualization = map[string]bool{}
	}
	s.values.EnvironmentVirtualization[id] = on
	if err := s.save(); err != nil {
		return errors.New("Le choix est fait mais n’a pas pu être enregistré.")
	}
	return nil
}

// EnvironmentMultiScreen tells whether an environment may show on several
// screens: it may unless chosen otherwise.
func (s *Store) EnvironmentMultiScreen(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if on, ok := s.values.EnvironmentMultiScreen[id]; ok {
		return on
	}
	return true
}

// SetEnvironmentMultiScreen changes and saves whether an environment may show
// on several screens; the change is kept in memory even when it cannot be
// saved.
func (s *Store) SetEnvironmentMultiScreen(id string, on bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentMultiScreen == nil {
		s.values.EnvironmentMultiScreen = map[string]bool{}
	}
	s.values.EnvironmentMultiScreen[id] = on
	if err := s.save(); err != nil {
		return errors.New("Le choix des écrans est fait mais n’a pas pu être enregistré.")
	}
	return nil
}

// EnvironmentNetwork tells whether an environment has its network: it has
// unless chosen otherwise.
func (s *Store) EnvironmentNetwork(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if on, ok := s.values.EnvironmentNetwork[id]; ok {
		return on
	}
	return true
}

// SetEnvironmentNetwork changes and saves whether an environment has its
// network; the change is kept in memory even when it cannot be saved.
func (s *Store) SetEnvironmentNetwork(id string, on bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentNetwork == nil {
		s.values.EnvironmentNetwork = map[string]bool{}
	}
	s.values.EnvironmentNetwork[id] = on
	if err := s.save(); err != nil {
		return errors.New("Le réseau est choisi mais n’a pas pu être enregistré.")
	}
	return nil
}

// EnvironmentGroup returns the archipelago of an environment: "1" unless
// chosen otherwise.
func (s *Store) EnvironmentGroup(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g, ok := s.values.EnvironmentGroups[id]; ok {
		return g
	}
	return policy.DefaultArchipelago
}

// SetEnvironmentGroup changes and saves the group of an environment; the
// change is kept in memory even when it cannot be saved.
func (s *Store) SetEnvironmentGroup(id string, group string) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	if !policy.ValidArchipelago(group) {
		return errors.New("Archipel inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.values.EnvironmentGroups[id]; !ok && len(s.values.EnvironmentGroups) >= policy.MaxArchipelagos {
		return errors.New("Trop d’îlots rangés dans des archipels.")
	}
	if s.values.EnvironmentGroups == nil {
		s.values.EnvironmentGroups = map[string]string{}
	}
	s.values.EnvironmentGroups[id] = group
	if err := s.save(); err != nil {
		return errors.New("L’archipel est choisi mais n’a pas pu être enregistré.")
	}
	return nil
}

// validGroupName checks the name of a group: a few words.
func validGroupName(n string) bool {
	return strings.TrimSpace(n) == n && n != "" && utf8.RuneCountInString(n) <= 32 && utf8.ValidString(n)
}

// GroupName returns the name of a group: « Archipel N » unless chosen
// otherwise.
func (s *Store) GroupName(group string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.values.GroupNames[group]; ok {
		return n
	}
	return "Archipel " + group
}

// SetGroupName changes and saves the name of a group, empty for the name by
// default; the change is kept in memory even when it cannot be saved.
func (s *Store) SetGroupName(group string, name string) error {
	if !policy.ValidArchipelago(group) {
		return errors.New("Archipel inconnu.")
	}
	name = strings.TrimSpace(name)
	if name != "" && !validGroupName(name) {
		return errors.New("Le nom d’un archipel tient en 32 caractères.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.GroupNames == nil {
		s.values.GroupNames = map[string]string{}
	}
	if name == "" {
		delete(s.values.GroupNames, group)
	} else {
		s.values.GroupNames[group] = name
	}
	if err := s.save(); err != nil {
		return errors.New("Le nom est choisi mais n’a pas pu être enregistré.")
	}
	return nil
}

// validRelease checks group choices.
func validRelease(r string) bool { return r == "stop" || r == "standby" || r == "none" }

// GroupRelease returns what happens to the environments in memory of a group
// when one of another group starts: standby unless chosen otherwise.
func (s *Store) GroupRelease(group string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.values.GroupReleases[group]; ok {
		return r
	}
	return "standby"
}

// SetGroupRelease changes and saves what happens to the environments of a
// group when one of another group starts; the change is kept in memory even
// when it cannot be saved.
func (s *Store) SetGroupRelease(group string, release string) error {
	if !policy.ValidArchipelago(group) {
		return errors.New("Archipel inconnu.")
	}
	if !validRelease(release) {
		return errors.New("Comportement inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.GroupReleases == nil {
		s.values.GroupReleases = map[string]string{}
	}
	s.values.GroupReleases[group] = release
	if err := s.save(); err != nil {
		return errors.New("Le comportement est choisi mais n’a pas pu être enregistré.")
	}
	return nil
}

// EnvironmentColors returns the colours the user chose, by identifier.
func (s *Store) EnvironmentColors() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	colors := map[string]string{}
	for id, c := range s.values.EnvironmentColors {
		colors[id] = c
	}
	return colors
}

// SetEnvironmentColor changes and saves the colour of an environment, empty
// for that of the catalog; the change is kept in memory even when it cannot
// be saved.
func (s *Store) SetEnvironmentColor(id, color string) error {
	if id == "" || len(id) > 64 || (color != "" && len(color) != 7) {
		return errors.New("Couleur invalide.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if color == "" {
		delete(s.values.EnvironmentColors, id)
	} else {
		if s.values.EnvironmentColors == nil {
			s.values.EnvironmentColors = map[string]string{}
		}
		s.values.EnvironmentColors[id] = color
	}
	if err := s.save(); err != nil {
		return errors.New("La couleur est choisie mais n’a pas pu être enregistrée.")
	}
	return nil
}

// EnvironmentIcons returns a copy of the chosen icon keys, by identifier.
func (s *Store) EnvironmentIcons() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	icons := map[string]string{}
	for id, icon := range s.values.EnvironmentIcons {
		icons[id] = icon
	}
	return icons
}

// SetEnvironmentIcon saves an icon key; empty restores the catalog choice.
func (s *Store) SetEnvironmentIcon(id, icon string) error {
	if id == "" || len(id) > 64 || (icon != "" && !environments.ValidIcon(icon)) {
		return errors.New("Icône inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if icon == "" {
		delete(s.values.EnvironmentIcons, id)
	} else {
		if s.values.EnvironmentIcons == nil {
			s.values.EnvironmentIcons = map[string]string{}
		}
		s.values.EnvironmentIcons[id] = icon
	}
	if err := s.save(); err != nil {
		return errors.New("L’icône est choisie mais n’a pas pu être enregistrée.")
	}
	return nil
}

// validScreens bounds what the file keeps: a few keys or names, as long as
// the primary screen's, once each.
func validScreens(id string, outputs []string) bool {
	if id == "" || len(id) > 64 || len(outputs) == 0 || len(outputs) > 16 {
		return false
	}
	for i, o := range outputs {
		if o == "" || len(o) > 256 || slices.Contains(outputs[:i], o) {
			return false
		}
	}
	return true
}

// save replaces the file atomically. The caller holds s.mu.
//
// It lets s.mu go while it writes, and takes it again before returning, so
// that no reader waits for the disk: the caller reads nothing more after.
// The space set aside, the values wait in memory and are written at the
// unlock, the last ones winning (personal.Kept).
func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	data, err := json.Marshal(s.values)
	if err != nil {
		return err
	}
	if s.file == nil {
		path := s.path
		s.file = &personal.Kept{Name: "preferences", Write: func(data []byte) error { return writeFile(path, data) }}
	}
	s.version++
	version, file := s.version, s.file
	s.mu.Unlock()
	defer s.mu.Lock()
	return file.Save(version, data)
}

// writeFile replaces the file at path atomically.
func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".preferences-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Forget drops everything chosen for an environment that leaves, so that
// another one taking its identifier later starts with nothing of it: no
// screens, no sound, no group, no device that served it last. Its device rules are osixia-atoll-agent's.
func (s *Store) Forget(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values.EnvironmentScreens, id)
	delete(s.values.EnvironmentAudio, id)
	delete(s.values.EnvironmentColors, id)
	delete(s.values.EnvironmentIcons, id)
	delete(s.values.EnvironmentNetwork, id)
	delete(s.values.EnvironmentMultiScreen, id)
	delete(s.values.EnvironmentBackground, id)
	delete(s.values.EnvironmentVirtualization, id)
	delete(s.values.EnvironmentSecureBoot, id)
	delete(s.values.EnvironmentGraphics3D, id)
	delete(s.values.EnvironmentGroups, id)
	maps.DeleteFunc(s.values.DeviceLast, func(_, env string) bool { return env == id })
	s.values.Shown = slices.DeleteFunc(s.values.Shown, func(other string) bool { return other == id })
	if err := s.save(); err != nil {
		return errors.New("Les réglages de cet îlot n’ont pas pu être effacés.")
	}
	return nil
}

// maxDeviceLast bounds the devices remembered.
const maxDeviceLast = 128

// validDeviceLast checks a device remembered: an identity as the devices
// declare them, and the identifier of an islet.
func validDeviceLast(identity, env string) bool {
	return (strings.HasPrefix(identity, "usb:") || strings.HasPrefix(identity, "bluetooth:")) && len(identity) <= 256 && utf8.ValidString(identity) &&
		env != "" && len(env) <= 64 && utf8.ValidString(env)
}

// DeviceLast returns, by identity, the islet each device last served.
func (s *Store) DeviceLast() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.values.DeviceLast)
}

// SetDeviceLast remembers the islet a device last served, or forgets it
// with an empty env, and saves; the oldest is not tracked: past the bound,
// a new device is not remembered.
func (s *Store) SetDeviceLast(identity, env string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if env == "" {
		if _, ok := s.values.DeviceLast[identity]; !ok {
			return nil
		}
		delete(s.values.DeviceLast, identity)
		return s.save()
	}
	if !validDeviceLast(identity, env) || s.values.DeviceLast[identity] == env {
		return nil
	}
	if _, ok := s.values.DeviceLast[identity]; !ok && len(s.values.DeviceLast) >= maxDeviceLast {
		return nil
	}
	if s.values.DeviceLast == nil {
		s.values.DeviceLast = map[string]string{}
	}
	s.values.DeviceLast[identity] = env
	return s.save()
}

// EnvironmentGroupChosen, GroupNameChosen and GroupReleaseChosen give what
// the person chose, and whether she chose: until then, the policy may
// propose its own (ARCHITECTURE.md 12.11).
func (s *Store) EnvironmentGroupChosen(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.values.EnvironmentGroups[id]
	return g, ok
}

func (s *Store) GroupNameChosen(group string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.values.GroupNames[group]
	return n, ok
}

func (s *Store) GroupReleaseChosen(group string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.values.GroupReleases[group]
	return r, ok
}

// DefaultIslet is the islet by default the person chose, empty for none.
func (s *Store) DefaultIslet() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.DefaultIslet
}

// SetDefaultIslet saves the islet by default, empty for none, the person's
// choice.
func (s *Store) SetDefaultIslet(id string) error {
	if len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.DefaultIslet = id
	s.choose(ChosenDefaultIslet)
	if err := s.save(); err != nil {
		return errors.New("L’îlot par défaut est choisi mais n’a pas pu être enregistré.")
	}
	return nil
}
