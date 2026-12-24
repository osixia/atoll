// Package display holds the screen settings of the host: the layout of the
// screens, the brightness of the built-in screen and the delay before the
// screens turn off (ARCHITECTURE.md 10.2). The host never sleeps: only the
// screens turn off.
//
// As for the mouse and the keyboard, the backend is labwc, the target
// compositor, driven through the wlroots output management protocol
// (wlr-randr), with kanshi to restore a saved layout when screens come and
// go, and swayidle to turn them off. Under another compositor, the screen
// settings are unavailable. The brightness goes through logind.
package display

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/ui/internal/labwc"
)

// Mode is a resolution with its refresh rate in hertz.
type Mode struct {
	Width   int     `json:"width"`
	Height  int     `json:"height"`
	Refresh float64 `json:"refresh"`
}

func (m Mode) same(o Mode) bool {
	return m.Width == o.Width && m.Height == o.Height && math.Abs(m.Refresh-o.Refresh) < 0.01
}

// Output is a screen plugged into the host. X and Y place it in the layout,
// in pixels of the screens: the compositor keeps every screen at scale 1,
// so that each window draws on the pixels of its screen and stays sharp.
// Scale is the size chosen for the screen, « Taille de l’affichage », which
// the interface applies itself (zoom of its pages, sizes of its windows);
// the environments receive the pixels of their place and keep their own
// scale (ARCHITECTURE.md 10.2).
type Output struct {
	Name             string    `json:"name"`
	Label            string    `json:"label"`
	Builtin          bool      `json:"builtin"`
	Enabled          bool      `json:"enabled"`
	Mode             Mode      `json:"mode"`
	Modes            []Mode    `json:"modes"`
	Scale            float64   `json:"scale"`
	Scales           []float64 `json:"scales"`
	AutoScale        bool      `json:"autoScale"`
	RecommendedScale float64   `json:"recommendedScale"`
	Rotation         int       `json:"rotation"`
	X                int       `json:"x"`
	Y                int       `json:"y"`
	// identity names the screen itself, whatever its connector, for the
	// saved layouts; empty when the screen does not tell.
	identity string
	// Physical dimensions and remembered manual scale never come from the UI.
	widthMM, heightMM int
	scaleTarget       float64
	// compositor is the scale the compositor applies, 1 once Osixia Atoll
	// has set it; another value comes from kanshi or another program.
	compositor float64
}

// Setting is what the user chooses for a screen.
type Setting struct {
	Name      string  `json:"name"`
	Enabled   bool    `json:"enabled"`
	Mode      Mode    `json:"mode"`
	Scale     float64 `json:"scale"`
	AutoScale bool    `json:"autoScale"`
	Rotation  int     `json:"rotation"`
	Y         int     `json:"y"`
}

// Layout places screens from left to right at their chosen heights, or shows
// the same picture on all of them.
type Layout struct {
	Outputs []Setting `json:"outputs"`
	Mirror  bool      `json:"mirror"`
}

// Brightness of the built-in screen, in percent.
type Brightness struct {
	Present bool `json:"present"`
	Level   int  `json:"level"`
}

// ScreenOffChoices are the delays offered before the screens turn off, in
// minutes; 0 keeps them on.
var ScreenOffChoices = []int{1, 2, 5, 10, 15, 30, 0}

// NightLight is the evening of the screens, always or between From and To,
// in minutes after midnight: Colors warms their colours, to Temperature in
// kelvins, the lower the warmer.
type NightLight struct {
	Mode        string `json:"mode"`
	From        int    `json:"from"`
	To          int    `json:"to"`
	Temperature int    `json:"temperature"`
	Colors      bool   `json:"colors"`
}

// UnmarshalJSON reads a night light, its colours warmed when it does not
// say: a night light saved before the choice did.
func (n *NightLight) UnmarshalJSON(data []byte) error {
	type plain NightLight
	v := plain{Colors: true}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*n = NightLight(v)
	return nil
}

// Night light modes.
const (
	NightOff      = "off"
	NightSchedule = "schedule"
	NightAlways   = "always"
)

// Limits of the night light temperature, as GNOME offers it.
const (
	MinTemperature = 1700
	MaxTemperature = 4700
	// dayTemperature is the colour of the screens without night light.
	dayTemperature = 6500
)

// DefaultNightLight is GNOME's default.
var DefaultNightLight = NightLight{Mode: NightOff, From: 20 * 60, To: 6 * 60, Temperature: 2700, Colors: true}

func (n NightLight) valid() bool {
	return (n.Mode == NightOff || n.Mode == NightSchedule || n.Mode == NightAlways) &&
		n.From >= 0 && n.From < 24*60 && n.To >= 0 && n.To < 24*60 &&
		n.Temperature >= MinTemperature && n.Temperature <= MaxTemperature
}

// ConfirmDelay is how long a new layout waits for the user to keep it, as
// the trials of osixia-atoll-agent (holders.TrialDuration): 30 s, enough for whoever
// answers slowly or with the keyboard.
const ConfirmDelay = 30 * time.Second

// State is what the interface shows.
type State struct {
	Outputs      []Output `json:"outputs"`
	Mirror       bool     `json:"mirror"`
	OutputsError string   `json:"outputsError"`
	// ConfirmDeadline is when the previous layout comes back, in Unix
	// milliseconds, unless the user keeps the new one; 0 when none waits.
	ConfirmDeadline  int64      `json:"confirmDeadline"`
	Brightness       Brightness `json:"brightness"`
	BrightnessError  string     `json:"brightnessError"`
	ScreenOff        int        `json:"screenOff"`
	ScreenOffChoices []int      `json:"screenOffChoices"`
	ScreenOffError   string     `json:"screenOffError"`
	NightLight       NightLight `json:"nightLight"`
	NightLightError  string     `json:"nightLightError"`
}

// screens reads and applies the layout somewhere.
type screens interface {
	read() ([]Output, error)
	apply([]Output) error
	// keep saves an applied layout for the next time these screens are
	// plugged.
	keep([]Output) error
	// logical tells that positions count logical pixels, so that a scaled
	// screen takes less room.
	logical() bool
}

type night interface {
	read() (NightLight, error)
	write(NightLight) error
}

type idle interface {
	read() (int, error)
	write(minutes int) error
}

type light interface {
	read() (Brightness, error)
	set(level int) error
}

// unavailable stands for a compositor other than labwc.
type unavailable struct{}

var errUnavailable = errors.New("Réglages des écrans disponibles seulement sous labwc.")

func (unavailable) read() ([]Output, error) { return nil, errUnavailable }
func (unavailable) apply([]Output) error    { return errUnavailable }
func (unavailable) keep([]Output) error     { return errUnavailable }
func (unavailable) logical() bool           { return true }

type unavailableIdle struct{}

func (unavailableIdle) read() (int, error)      { return 0, errUnavailable }
func (unavailableIdle) write(minutes int) error { return errUnavailable }

type unavailableNight struct{}

func (unavailableNight) read() (NightLight, error) { return DefaultNightLight, errUnavailable }
func (unavailableNight) write(NightLight) error    { return errUnavailable }

// runner is a backend that follows the session, such as the swayidle and
// kanshi processes under labwc.
type runner interface{ run(ctx context.Context) }

// watcher is a backend that reports its changes as they happen, such as the
// brightness changed with the keys of the keyboard.
type watcher interface {
	watch(ctx context.Context, changed func())
}

// Service reads and changes the settings.
type Service struct {
	screens screens
	idle    idle
	light   light
	night   night

	mu       sync.Mutex
	state    State
	changed  func()
	previous []Output // layout before the one waiting for confirmation
	// pending keeps previous on disk, in the session's runtime directory,
	// while a layout waits: empty outside labwc.
	pending    string
	timer      *time.Timer
	scaleSeen  map[string]scaleSignature
	scaleError string
}

// pollPeriod reads everything again when nothing tells the screens plugged
// in; slowPeriod when the kernel does (watcher), only for what it does not
// see, such as the windows of a nested labwc. After an event of the
// screens, they are read at settleSoon, the burst of a plug over, and again
// at settleLate, once kanshi placed them.
const (
	pollPeriod = 3 * time.Second
	slowPeriod = 30 * time.Second
	settleSoon = 300 * time.Millisecond
	settleLate = 2 * time.Second
)

// New chooses the backends: labwc when the interface runs in labwc with its
// configuration file; the brightness goes through logind.
func New(labwcConfig string) *Service {
	s := &Service{}
	if labwcConfig != "" && labwcRunning() {
		l := newLabwc(labwcConfig)
		s.screens, s.idle, s.light, s.night = l, labwcIdle{l}, backlight{}, labwcNight{l}
		s.pending = filepath.Join(filepath.Dir(labwcConfig), "pending-layout.json")
	} else {
		s.screens, s.idle, s.light, s.night = unavailable{}, unavailableIdle{}, backlight{}, unavailableNight{}
	}
	return s.start()
}

// start reads the first state and applies the automatic scales.
func (s *Service) start() *Service {
	s.restorePending()
	s.state = s.load(State{})
	if s.syncScales(s.state.Outputs) {
		s.state = s.load(s.state)
	}
	return s
}

// load reads everything; the confirmation in progress is kept.
func (s *Service) load(st State) State {
	outputs, err := s.screens.read()
	return s.loadWith(st, outputs, err)
}

// loadWith is load with the screens already read.
func (s *Service) loadWith(st State, outputs []Output, err error) State {
	st.ScreenOffChoices = ScreenOffChoices
	st.Outputs, st.OutputsError = []Output{}, s.scaleError
	if err != nil {
		st.OutputsError = err.Error()
	} else {
		st.Outputs = sorted(sized(outputs))
	}
	st.Mirror = mirrored(st.Outputs)
	st.Brightness, st.BrightnessError = Brightness{}, ""
	if b, err := s.light.read(); err != nil {
		st.BrightnessError = err.Error()
	} else {
		st.Brightness = b
	}
	st.NightLight, st.NightLightError = DefaultNightLight, ""
	if n, err := s.night.read(); err != nil {
		st.NightLightError = err.Error()
	} else {
		st.NightLight = n
	}
	st.ScreenOffError = ""
	if minutes, err := s.idle.read(); err != nil {
		st.ScreenOffError = err.Error()
	} else {
		st.ScreenOff = minutes
	}
	return st
}

// sized gives each screen with the automatic choice the size its mode and
// its dimensions call for: a change of mode changes it, without any change
// of the compositor.
func sized(outputs []Output) []Output {
	for i := range outputs {
		o := &outputs[i]
		o.RecommendedScale = automaticScale(*o)
		if o.AutoScale && o.Enabled {
			o.Scale = o.RecommendedScale
		}
	}
	return outputs
}

// sorted lists the enabled screens from left to right, then the others.
func sorted(outputs []Output) []Output {
	outputs = slices.Clone(outputs)
	slices.SortStableFunc(outputs, func(a, b Output) int {
		switch {
		case a.Enabled != b.Enabled:
			if a.Enabled {
				return -1
			}
			return 1
		case a.X != b.X:
			return a.X - b.X
		}
		return a.Y - b.Y
	})
	return outputs
}

// mirrored tells that several enabled screens show the same picture.
func mirrored(outputs []Output) bool {
	var on []Output
	for _, o := range outputs {
		if o.Enabled {
			on = append(on, o)
		}
	}
	if len(on) < 2 {
		return false
	}
	for _, o := range on[1:] {
		if o.X != on[0].X || o.Y != on[0].Y {
			return false
		}
	}
	return true
}

// Run follows the screens until ctx ends, calling changed after a change
// that no call reported, such as a screen plugged in.
func (s *Service) Run(ctx context.Context, changed func()) {
	s.mu.Lock()
	s.changed = changed
	s.mu.Unlock()
	if r, ok := s.screens.(runner); ok {
		go r.run(ctx)
	}
	// A burst of changes, such as a held brightness key, is read once.
	events, screens := make(chan struct{}, 1), make(chan struct{}, 1)
	signal := func(c chan struct{}) func() {
		return func() {
			select {
			case c <- struct{}{}:
			default:
			}
		}
	}
	if w, ok := s.light.(watcher); ok {
		go w.watch(ctx, signal(events))
	}
	period := pollPeriod
	// lost is closed when the events of the screens can no longer be
	// received: they are read again every pollPeriod.
	var lost chan struct{}
	if w, ok := s.screens.(watcher); ok {
		period, lost = slowPeriod, make(chan struct{})
		go func() { w.watch(ctx, signal(screens)); close(lost) }()
	}
	tick := time.NewTicker(period)
	defer tick.Stop()
	// kanshi, started by run, lays out a kept layout just after the first
	// reading, without an event of the kernel: the screens are read again
	// as after a plug, not at the next slowPeriod, which left the windows
	// of the session at the size of before for 30 s.
	soon, late := time.NewTimer(settleSoon), time.NewTimer(settleLate)
	defer soon.Stop()
	defer late.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
			s.refresh()
		case <-screens:
			soon.Reset(settleSoon)
			late.Reset(settleLate)
		case <-soon.C:
			s.refresh()
			s.settled()
		case <-late.C:
			s.refresh()
			s.settled()
		case <-tick.C:
			s.refresh()
		case <-lost:
			lost = nil
			if ctx.Err() == nil {
				log.Printf("display: screens plugged in no longer followed, read every %v", pollPeriod)
				tick.Reset(pollPeriod)
			}
		}
	}
}

// settled tells a backend that asks for it that the screens were just laid
// out: after a plug and at the start, never at each reading.
func (s *Service) settled() {
	if b, ok := s.screens.(interface{ settled() }); ok {
		b.settled()
	}
}

// refresh reads everything again and reports a change.
// rescue turns a screen on when none is, once the screens on are unplugged:
// the built-in screen, else the first screen plugged, as on a desktop
// computer, in its first mode. A layout waiting to be kept no longer
// applies. The caller holds s.mu.
func (s *Service) rescue(outputs []Output) bool {
	if len(outputs) == 0 || slices.ContainsFunc(outputs, func(o Output) bool { return o.Enabled }) {
		return false
	}
	placed := slices.Clone(outputs)
	o := &placed[max(slices.IndexFunc(placed, func(o Output) bool { return o.Builtin }), 0)]
	o.Enabled, o.X, o.Y = true, 0, 0
	if !slices.ContainsFunc(o.Modes, o.Mode.same) && len(o.Modes) > 0 {
		o.Mode = o.Modes[0]
	}
	// A screen off tells no scale.
	if o.Scale <= 0 || !slices.ContainsFunc(o.Scales, func(sc float64) bool { return math.Abs(sc-o.Scale) < 0.001 }) {
		o.Scale = 1
	}
	if err := s.screens.apply(placed); err != nil {
		log.Printf("display: no screen on, %s does not turn on: %v", o.Name, err)
		return true
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer, s.previous, s.state.ConfirmDeadline = nil, nil, 0
		s.forgetPrevious()
	}
	return true
}

func (s *Service) refresh() {
	s.mu.Lock()
	before := s.state
	// The screens are read once, again only after rescue or the scales
	// changed them: each reading is a wlr-randr.
	outputs, err := s.screens.read()
	if err == nil && (s.rescue(outputs) || s.syncScales(outputs)) {
		outputs, err = s.screens.read()
	}
	s.state = s.loadWith(s.state, outputs, err)
	same := reflect.DeepEqual(before, s.state)
	changed := s.changed
	s.mu.Unlock()
	if !same && changed != nil {
		changed()
	}
}

func (s *Service) Current() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

var rotations = []int{0, 90, 180, 270}

// arrange checks a layout against the plugged screens and places them.
func arrange(current []Output, l Layout, logical bool) ([]Output, error) {
	if len(l.Outputs) != len(current) {
		return nil, errors.New("Les écrans ont changé. Réessayez.")
	}
	var placed []Output
	enabled := 0
	for _, setting := range l.Outputs {
		i := slices.IndexFunc(current, func(o Output) bool { return o.Name == setting.Name })
		if i < 0 || slices.ContainsFunc(placed, func(o Output) bool { return o.Name == setting.Name }) {
			return nil, errors.New("Les écrans ont changé. Réessayez.")
		}
		o := current[i]
		if setting.Y < -32768 || setting.Y > 32768 {
			return nil, errors.New("La position de cet écran est trop éloignée.")
		}
		o.Y = setting.Y
		o.Enabled = setting.Enabled
		if o.Enabled {
			enabled++
			// A screen off tells neither its mode nor its scale: turned on, it
			// comes back in its first mode, or in its own when it lists none,
			// as the screens of a nested compositor once off. Reuse its remembered
			// scale, or choose its automatic value when requested.
			mode, scale := setting.Mode, setting.Scale
			if mode == (Mode{}) && len(o.Modes) > 0 {
				mode = o.Modes[0]
			}
			if scale <= 0 {
				scale = o.scaleTarget
				if scale <= 0 {
					scale = 1
				}
			}
			j := slices.IndexFunc(o.Modes, mode.same)
			if j < 0 && (len(o.Modes) > 0 || mode != (Mode{})) {
				return nil, errors.New("Résolution non prise en charge par cet écran.")
			}
			if !slices.Contains(rotations, setting.Rotation) {
				return nil, errors.New("Rotation inconnue.")
			}
			o.Mode, o.Rotation = mode, setting.Rotation
			o.RecommendedScale = automaticScale(o)
			if setting.AutoScale {
				scale = o.RecommendedScale
			}
			if !slices.ContainsFunc(o.Scales, func(sc float64) bool { return math.Abs(sc-scale) < 0.001 }) {
				return nil, errors.New("Mise à l’échelle non prise en charge par cet écran.")
			}
			o.Mode, o.Rotation, o.Scale = Mode{}, setting.Rotation, scale
			if j >= 0 {
				o.Mode = o.Modes[j]
			}
		}
		o.AutoScale = setting.AutoScale
		if o.Enabled || o.Scale > 0 {
			o.scaleTarget = o.Scale
		}
		placed = append(placed, o)
	}
	if enabled == 0 {
		return nil, errors.New("Gardez au moins un écran allumé.")
	}
	x, top := 0, 32768
	var first *Output
	for i := range placed {
		o := &placed[i]
		if !o.Enabled {
			continue
		}
		if l.Mirror {
			if first != nil && (o.Mode.Width != first.Mode.Width || o.Mode.Height != first.Mode.Height || o.Scale != first.Scale || o.Rotation != first.Rotation) {
				return nil, errors.New("Pour recopier, choisissez la même résolution, la même échelle et la même rotation sur les écrans.")
			}
			if first == nil {
				first = o
			}
			o.X, o.Y = 0, 0
			continue
		}
		o.X = x
		top = min(top, o.Y)
		x += width(*o, logical)
	}
	if !l.Mirror {
		var previous *Output
		for i := range placed {
			o := &placed[i]
			if !o.Enabled {
				continue
			}
			o.Y -= top
			if previous != nil && height(*previous, logical) > 0 && height(*o, logical) > 0 && min(previous.Y+height(*previous, logical), o.Y+height(*o, logical)) <= max(previous.Y, o.Y) {
				return nil, errors.New("Gardez un bord commun entre les écrans pour pouvoir passer de l’un à l’autre.")
			}
			previous = o
		}
	}
	return placed, nil
}

func height(o Output, logical bool) int {
	o.Mode.Width, o.Mode.Height = o.Mode.Height, o.Mode.Width
	return width(o, logical)
}

// width is the room a screen takes in the layout.
func width(o Output, logical bool) int {
	w := o.Mode.Width
	if o.Rotation == 90 || o.Rotation == 270 {
		w = o.Mode.Height
	}
	if logical {
		return int(math.Round(float64(w) / o.Scale))
	}
	return w
}

// SetLayout applies a layout. Unless the system asks itself, the previous
// layout comes back after ConfirmDelay if the user does not keep this one.
func (s *Service) SetLayout(l Layout) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.screens.read()
	if err != nil {
		return err
	}
	placed, err := arrange(current, l, s.screens.logical())
	if err != nil {
		return err
	}
	if tester, ok := s.screens.(interface {
		test(context.Context, []Output) error
	}); ok {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		placed, err = fitEnabledOutput(ctx, current, l, placed, s.screens.logical(), tester.test)
		if err != nil {
			return err
		}
	}
	// While a layout waits, the one to restore stays the one before it.
	if s.timer == nil {
		s.previous = current
	} else {
		s.timer.Stop()
	}
	err = s.screens.apply(placed)
	s.timer, s.state.ConfirmDeadline = nil, 0
	if err == nil {
		s.scaleError = ""
		var t *time.Timer
		t = time.AfterFunc(ConfirmDelay, func() { s.expire(t) })
		s.timer = t
		s.state.ConfirmDeadline = time.Now().Add(ConfirmDelay).UnixMilli()
		s.rememberPrevious()
	} else {
		s.forgetPrevious()
	}
	s.state = s.load(s.state)
	return err
}

// expire brings the previous layout back, unless the timer t was replaced
// or stopped meanwhile.
func (s *Service) expire(t *time.Timer) {
	s.mu.Lock()
	if s.timer != t {
		s.mu.Unlock()
		return
	}
	if err := s.revert(); err != nil {
		log.Printf("display: the previous layout does not come back: %v", err)
	}
	changed := s.changed
	s.mu.Unlock()
	if changed != nil {
		changed()
	}
}

var errNothingWaits = errors.New("Aucune disposition n’attend de confirmation.")

// KeepLayout keeps the layout waiting for confirmation.
func (s *Service) KeepLayout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer == nil {
		return errNothingWaits
	}
	s.timer.Stop()
	s.timer, s.previous, s.state.ConfirmDeadline = nil, nil, 0
	s.forgetPrevious()
	current, err := s.screens.read()
	if err == nil {
		err = s.screens.keep(current)
	}
	s.state = s.load(s.state)
	return err
}

// RevertLayout brings back the layout before the one waiting.
func (s *Service) RevertLayout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer == nil {
		return errNothingWaits
	}
	return s.revert()
}

// revert applies the previous layout; the caller holds s.mu. A screen turned
// on again may land elsewhere than asked, labwc placing it beside the others:
// the layout applies once more when it did not come back as it was.
func (s *Service) revert() error {
	s.timer.Stop()
	err := s.screens.apply(s.previous)
	if current, readErr := s.screens.read(); err == nil && readErr == nil && !samePlaces(current, s.previous) {
		err = s.screens.apply(s.previous)
	}
	s.timer, s.previous, s.state.ConfirmDeadline = nil, nil, 0
	s.forgetPrevious()
	s.state = s.load(s.state)
	return err
}

// rememberPrevious writes the layout to restore while one waits, so that an
// interface restarted within ConfirmDelay still brings it back: the waiting
// layout may leave no image. The caller holds s.mu.
func (s *Service) rememberPrevious() {
	if s.pending == "" {
		return
	}
	data, err := json.Marshal(s.previous)
	if err == nil {
		err = labwc.Replace(s.pending, data)
	}
	if err != nil {
		log.Printf("display: the layout to restore is not kept: %v", err)
	}
}

// forgetPrevious removes it once nothing waits. The caller holds s.mu.
func (s *Service) forgetPrevious() {
	if s.pending != "" {
		_ = os.Remove(s.pending)
	}
}

// maxPending bounds the file read back: a few screens take a few KiB.
const maxPending = 64 << 10

// restorePending brings back, once at start, the layout an interface
// stopped while another waited for confirmation. Only the placement of
// the screens plugged now is taken from the file, checked against what
// they offer; a different set of screens, or no screen on, discards it.
func (s *Service) restorePending() {
	if s.pending == "" {
		return
	}
	f, err := os.Open(s.pending)
	if err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPending+1))
	f.Close()
	_ = os.Remove(s.pending)
	var saved []Output
	if err != nil || len(data) > maxPending || json.Unmarshal(data, &saved) != nil {
		return
	}
	current, err := s.screens.read()
	if err != nil || len(saved) != len(current) {
		return
	}
	placed := slices.Clone(current)
	for i := range placed {
		o := &placed[i]
		j := slices.IndexFunc(saved, func(p Output) bool { return p.Name == o.Name })
		if j < 0 {
			return
		}
		p := saved[j]
		if !slices.Contains(rotations, p.Rotation) || (p.Enabled && !slices.ContainsFunc(o.Modes, p.Mode.same)) {
			return
		}
		o.Enabled, o.Rotation, o.X, o.Y = p.Enabled, p.Rotation, p.X, p.Y
		if p.Enabled {
			o.Mode = p.Mode
		}
		if slices.ContainsFunc(o.Scales, func(sc float64) bool { return math.Abs(sc-p.Scale) < 0.001 }) {
			o.Scale = p.Scale
		}
	}
	if !slices.ContainsFunc(placed, func(o Output) bool { return o.Enabled }) {
		return
	}
	if err := s.screens.apply(placed); err != nil {
		log.Printf("display: the layout left waiting does not come back: %v", err)
	}
}

// SetBrightness changes the brightness of the built-in screen, in percent.
// It never goes down to 0, which would look like a screen off.
func (s *Service) SetBrightness(level int) error {
	if level < 1 || level > 100 {
		return errors.New("Luminosité hors limites.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.state.Brightness.Present {
		return errors.New("La luminosité de cet écran ne se règle pas depuis Osixia Atoll.")
	}
	err := s.light.set(level)
	s.state = s.load(s.state)
	return err
}

// KeepPrimary keeps the key of the primary screen the person chose with the
// choices of the screens, for the start window (KeptPrimary); nothing
// outside labwc.
func (s *Service) KeepPrimary(key string) error {
	p, ok := s.screens.(interface{ setPrimary(string) error })
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return p.setPrimary(key)
}

// SetNightLight changes the night light.
func (s *Service) SetNightLight(n NightLight) error {
	if !n.valid() {
		return errors.New("Réglage du mode nuit hors limites.")
	}
	if n.Mode == NightSchedule && n.From == n.To {
		return errors.New("Choisissez des heures de début et de fin différentes.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.night.write(n)
	s.state = s.load(s.state)
	return err
}

// SetScreenOff changes the delay before the screens turn off.
func (s *Service) SetScreenOff(minutes int) error {
	if !slices.Contains(ScreenOffChoices, minutes) {
		return errors.New("Délai d’extinction inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.idle.write(minutes)
	s.state = s.load(s.state)
	return err
}

// locker is a backend that locks the computer after an inactivity, such as
// swayidle under labwc.
type locker interface{ setLock(idleLock) }

func (l labwcIdle) setLock(lock idleLock) { l.labwcScreens.setLock(lock) }

// SetIdleLock follows the lock by inactivity (ARCHITECTURE.md 11.1.3,
// « Inactivité »): minutes without a key nor a click, 0 for not at all,
// and awake, « Rester allumé », which keeps the screens on and the computer
// unlocked. event takes "dim", dimBefore seconds before, for the veils of
// the warning, "undim" at a key
// or a click, and "lock". Seen by the compositor, keys and clicks in the
// islets included; outside labwc, nothing. lidClosed keeps the built-in
// screen off, the others following their own delay.
func (s *Service) SetIdleLock(minutes int, awake, lidClosed bool, event func(string)) {
	if l, ok := s.idle.(locker); ok {
		l.setLock(idleLock{minutes: minutes, awake: awake, lidClosed: lidClosed, event: event})
	}
}

// samePlaces tells whether the screens are on or off, and placed, as in want.
func samePlaces(got, want []Output) bool {
	for _, w := range want {
		i := slices.IndexFunc(got, func(g Output) bool { return g.Name == w.Name })
		if i < 0 || got[i].Enabled != w.Enabled || (w.Enabled && (got[i].X != w.X || got[i].Y != w.Y)) {
			return false
		}
	}
	return true
}
