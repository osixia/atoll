// Package input keeps the keyboard and the mouse settings of the computer on
// our ISO (ARCHITECTURE.md 10.5 and 10.6): its session account forgets
// everything at each start, and the layout serves the whole computer, the
// entry of the personal secret before the session included. In an added
// session, the interface keeps them for the person and the Linux keeps its
// own. The accessibility of the window of the start, before a person is
// chosen, is kept here in every mode (ARCHITECTURE.md 10.8).
package input

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

var errInvalid = errors.New("Disposition du clavier inconnue.")

// Bounds of the settings, those of the interface.
const (
	MinDelay, MaxDelay = 150, 2000
	MinRate, MaxRate   = 5, 60
	maxFile            = 4 << 10
)

// An XKB layout and its variant: they go to systemd-localed, then into the
// files of the system.
var (
	xkbLayout  = regexp.MustCompile(`^[a-z]{2,8}$`)
	xkbVariant = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// SplitLayout turns "fr+bepo" into its XKB layout and variant, false when
// either is not an XKB name.
func SplitLayout(layout string) (string, string, bool) {
	l, v, hasVariant := strings.Cut(layout, "+")
	return l, v, xkbLayout.MatchString(l) && (!hasVariant || xkbVariant.MatchString(v))
}

// Validate checks the parts of s given.
func Validate(s *agentv1.InputSettings) error {
	if s == nil || s.Keyboard == nil && s.Pointer == nil && s.Accessibility == nil {
		return errors.New("Aucun réglage du clavier, de la souris ni de l’accessibilité.")
	}
	if a := s.Accessibility; a != nil && (!policy.ValidVoiceSpeed(int(a.VoiceSpeed)) || !validChosen(a.Chosen) || len(a.Imposed) > 0 || len(a.OrganizationImposed) > 0 || a.StartSoundOff) {
		return errors.New("Réglages de l’accessibilité invalides.")
	}
	if k := s.Keyboard; k != nil {
		if _, _, ok := SplitLayout(k.Layout); !ok {
			return errors.New("Disposition du clavier inconnue.")
		}
		if k.Delay < MinDelay || k.Delay > MaxDelay || k.Rate < MinRate || k.Rate > MaxRate {
			return errors.New("Répétition des touches hors limites.")
		}
	}
	if p := s.Pointer; p != nil && (math.IsNaN(p.Speed) || p.Speed < -1 || p.Speed > 1) {
		return errors.New("Vitesse du pointeur hors limites.")
	}
	return nil
}

// Store keeps the settings in a private file of osixia-atoll-agent.
type Store struct {
	path string
	mu   sync.Mutex
	kept *agentv1.InputSettings
}

// Open reads the settings kept at path; a file missing, too large or not
// valid counts as none.
func Open(path string) *Store {
	s := &Store{path: path, kept: &agentv1.InputSettings{}}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > maxFile {
		return s
	}
	kept, err := decode(data)
	if err != nil {
		return s
	}
	s.kept = kept
	return s
}

// Check tells whether the settings of data read, for a return to the
// version of Atoll before (ARCHITECTURE.md 13.3).
func Check(data []byte) error {
	_, err := decode(data)
	return err
}

func decode(data []byte) (*agentv1.InputSettings, error) {
	if len(data) > maxFile {
		return nil, errors.New("input settings: too large")
	}
	kept := &agentv1.InputSettings{}
	if err := protojson.Unmarshal(data, kept); err != nil {
		return nil, err
	}
	if kept.Keyboard != nil || kept.Pointer != nil || kept.Accessibility != nil {
		if err := Validate(kept); err != nil {
			return nil, err
		}
	}
	return kept, nil
}

// Get returns a copy of the settings kept.
func (s *Store) Get() *agentv1.InputSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return proto.Clone(s.kept).(*agentv1.InputSettings)
}

// Set keeps the parts of next given, the others as they were; it tells the
// layout before and after.
func (s *Store) Set(next *agentv1.InputSettings) (before, after string, err error) {
	if err := Validate(next); err != nil {
		return "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := proto.Clone(s.kept).(*agentv1.InputSettings)
	before = kept.GetKeyboard().GetLayout()
	if next.Keyboard != nil {
		kept.Keyboard = proto.Clone(next.Keyboard).(*agentv1.KeyboardSettings)
	}
	if next.Pointer != nil {
		kept.Pointer = proto.Clone(next.Pointer).(*agentv1.PointerSettings)
	}
	if next.Accessibility != nil {
		kept.Accessibility = proto.Clone(next.Accessibility).(*agentv1.StartAccessibility)
	}
	data, err := protojson.Marshal(kept)
	if err != nil {
		return "", "", err
	}
	if err := writePrivate(s.path, data); err != nil {
		return "", "", err
	}
	s.kept = kept
	return before, kept.GetKeyboard().GetLayout(), nil
}

// writePrivate replaces path atomically, readable by root alone.
func writePrivate(path string, data []byte) error {
	return agentipc.Explain("input: settings", agentipc.NotSaved, writePrivateFile(path, data))
}

func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
