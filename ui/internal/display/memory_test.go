package display

import "slices"

// memory simulates a laptop screen and an external screen for the tests.
type memory struct {
	outputs   []Output
	minutes   int
	backlight Brightness
	night     NightLight
}

var testScales = []float64{1, 1.25, 1.5, 1.75, 2}

func newMemory() *memory {
	builtin := []Mode{{Width: 1920, Height: 1200, Refresh: 60}, {Width: 1920, Height: 1080, Refresh: 60}, {Width: 1680, Height: 1050, Refresh: 60}, {Width: 1280, Height: 800, Refresh: 60}}
	external := []Mode{{Width: 3840, Height: 2160, Refresh: 60}, {Width: 2560, Height: 1440, Refresh: 59.951}, {Width: 1920, Height: 1080, Refresh: 60}}
	return &memory{
		outputs: []Output{
			{Name: "eDP-1", Label: "Écran intégré", Builtin: true, Enabled: true, Mode: builtin[0], Modes: builtin, Scale: 1.25, Scales: testScales, AutoScale: true, RecommendedScale: 1.25, widthMM: 331, heightMM: 207},
			{Name: "HDMI-A-1", Label: "Dell U2723QE", Enabled: true, Mode: external[1], Modes: external, Scale: 1, Scales: testScales, X: 1920, AutoScale: true, RecommendedScale: 1, widthMM: 597, heightMM: 336},
		},
		minutes:   5,
		backlight: Brightness{Present: true, Level: 60},
		night:     DefaultNightLight,
	}
}

func (m *memory) read() ([]Output, error) { return slices.Clone(m.outputs), nil }
func (m *memory) apply(o []Output) error  { m.outputs = slices.Clone(o); return nil }
func (m *memory) keep([]Output) error     { return nil }
func (m *memory) logical() bool           { return false }

func (m *memory) write(minutes int) error { m.minutes = minutes; return nil }

// memory is also the idle and light backends; read is taken by screens.
type memoryIdle struct{ *memory }

func (m memoryIdle) read() (int, error) { return m.minutes, nil }

type memoryLight struct{ *memory }

func (m memoryLight) read() (Brightness, error) { return m.backlight, nil }
func (m memoryLight) set(level int) error       { m.backlight.Level = level; return nil }

type memoryNight struct{ *memory }

func (m memoryNight) read() (NightLight, error) { return m.night, nil }
func (m memoryNight) write(n NightLight) error  { m.night = n; return nil }

// newTestService is a service on the simulated screens.
func newTestService() *Service {
	m := newMemory()
	s := &Service{screens: m, idle: memoryIdle{m}, light: memoryLight{m}, night: memoryNight{m}}
	return s.start()
}
