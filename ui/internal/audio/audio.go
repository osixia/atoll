// Package audio reads and changes the host audio settings of the user
// session through PipeWire.
//
// It runs in the Wails backend under the session account: volume, mute and
// default devices do not need root privileges.
package audio

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/ui/internal/oscommand"
)

const unavailable = "Audio indisponible. Vérifie PipeWire, WirePlumber, pw-dump et la sortie audio par défaut."

// Level is the volume and mute state of one input or output.
type Level struct {
	Volume   int    `json:"volume"`
	Muted    bool   `json:"muted"`
	Revision uint64 `json:"revision"`
}

// Device is an audio input or output the user can select.
type Device struct {
	ID      string `json:"id"` // PipeWire object.serial, never an arbitrary command target
	Name    string `json:"name"`
	Default bool   `json:"default"`
}

// Update is the complete audio state sent to the interface.
type Update struct {
	Audio           Level    `json:"audio"`
	Error           string   `json:"error"`
	Microphone      Level    `json:"microphone"`
	MicrophoneError string   `json:"microphoneError"`
	Speakers        []Device `json:"speakers"`
	Microphones     []Device `json:"microphones"`
	DevicesError    string   `json:"devicesError"`
}

// Service owns the audio state.
type Service struct {
	USBPriority *USBPriorityPolicy
	// GraphChanged wakes consumers without running commands on the decoder.
	// Set before Run; callbacks must not block.
	GraphChanged func()
	graphMu      sync.Mutex
	graph        GraphSnapshot

	mu     sync.Mutex
	state  Update
	notify func(Update)

	io       sync.Mutex // serialises reads and writes of the host settings
	topology topology   // guarded by io

	meterMu   sync.Mutex
	meterStop context.CancelFunc
}

// New returns a service with a pending state.
func New() *Service {
	s := &Service{USBPriority: NewUSBPriorityPolicy()}
	pending := "Connexion à l’audio…"
	s.state = Update{Error: pending, MicrophoneError: pending, DevicesError: pending, Speakers: []Device{}, Microphones: []Device{}}
	return s
}

// Current returns a copy of the state.
func (s *Service) Current() Update {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.state
	u.Speakers = append([]Device{}, u.Speakers...)
	u.Microphones = append([]Device{}, u.Microphones...)
	return u
}

func (s *Service) publish(update Update) {
	s.mu.Lock()
	old := s.state
	if update.Audio.Volume == old.Audio.Volume && update.Audio.Muted == old.Audio.Muted && update.Error == old.Error &&
		update.Microphone.Volume == old.Microphone.Volume && update.Microphone.Muted == old.Microphone.Muted && update.MicrophoneError == old.MicrophoneError &&
		update.DevicesError == old.DevicesError && reflect.DeepEqual(update.Speakers, old.Speakers) && reflect.DeepEqual(update.Microphones, old.Microphones) {
		s.mu.Unlock()
		return
	}
	update.Audio.Revision = old.Audio.Revision + 1
	update.Microphone.Revision = update.Audio.Revision
	s.state = update
	notify := s.notify
	s.mu.Unlock()
	if notify != nil {
		notify(update)
	}
}

// SetVolume changes the default output volume, from 0 to 100.
func (s *Service) SetVolume(volume int) error {
	if volume < 0 || volume > 100 {
		return errors.New("volume hors limites")
	}
	return s.setOutput("volume", strconv.Itoa(volume))
}

// SetMuted mutes or unmutes the default output.
func (s *Service) SetMuted(muted bool) error {
	return s.setOutput("mute", boolValue(muted))
}

// SetMicrophoneVolume changes the default input volume, from 0 to 100.
func (s *Service) SetMicrophoneVolume(volume int) error {
	if volume < 0 || volume > 100 {
		return errors.New("volume du microphone hors limites")
	}
	return s.setInput("volume", strconv.Itoa(volume))
}

// SetMicrophoneMuted mutes or unmutes the default input.
func (s *Service) SetMicrophoneMuted(muted bool) error {
	return s.setInput("mute", boolValue(muted))
}

func (s *Service) setOutput(operation, value string) error {
	return s.set("@DEFAULT_AUDIO_SINK@", operation, value, "impossible de modifier le son", func(u *Update) *Level { return &u.Audio })
}

func (s *Service) setInput(operation, value string) error {
	return s.set("@DEFAULT_AUDIO_SOURCE@", operation, value, "Impossible de modifier le microphone.", func(u *Update) *Level { return &u.Microphone })
}

func (s *Service) set(target, operation, value, failure string, level func(*Update) *Level) error {
	s.io.Lock()
	defer s.io.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := []string{"set-mute", target, value}
	if operation == "volume" {
		args = []string{"set-volume", "--limit", "1.0", target, value + "%"}
	}
	if _, err := oscommand.Run(ctx, "/usr/bin/wpctl", args...); err != nil {
		return errors.New(failure)
	}
	s.readAndPublish(ctx)
	return nil
}

// Called with io held: a read cannot publish an old value after a write.
func (s *Service) readAndPublish(ctx context.Context) {
	update := s.Current()
	level, err := readLevel(ctx, "@DEFAULT_AUDIO_SINK@")
	update.Audio, update.Error = level, ""
	if err != nil {
		update.Error = unavailable
	}
	update.Microphone, err = readLevel(ctx, "@DEFAULT_AUDIO_SOURCE@")
	update.MicrophoneError = ""
	if err != nil {
		update.MicrophoneError = "Microphone indisponible. Vérifiez l’entrée audio par défaut."
	}
	if s.topology.Nodes != nil {
		update.Speakers, update.Microphones = deviceLists(s.topology)
		update.DevicesError = ""
	}
	s.publish(update)
}

func readLevel(ctx context.Context, target string) (Level, error) {
	out, err := oscommand.Run(ctx, "/usr/bin/wpctl", "get-volume", target)
	if err != nil {
		return Level{}, err
	}
	return parseLevel(out)
}

func parseLevel(out string) (Level, error) {
	f := strings.Fields(out)
	if len(f) < 2 || f[0] != "Volume:" {
		return Level{}, errors.New("invalid volume response")
	}
	v, err := strconv.ParseFloat(f[1], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return Level{}, errors.New("invalid volume")
	}
	return Level{Volume: int(math.Round(math.Min(v, 1) * 100)), Muted: strings.Contains(out, "[MUTED]")}, nil
}

func boolValue(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// Feedback is an audio device state as the Osixia Atoll bar shows it.
type Feedback struct {
	Available bool
	Volume    int
	Muted     bool
}

// Feedback returns the default output state for the bars.
func (s *Service) Feedback() Feedback {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Error != "" {
		return Feedback{}
	}
	return Feedback{Available: true, Volume: s.state.Audio.Volume, Muted: s.state.Audio.Muted}
}

// InputFeedback returns the default input state for the bars.
func (s *Service) InputFeedback() Feedback {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.MicrophoneError != "" {
		return Feedback{}
	}
	return Feedback{Available: true, Volume: s.state.Microphone.Volume, Muted: s.state.Microphone.Muted}
}
