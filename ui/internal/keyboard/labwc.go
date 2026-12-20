package keyboard

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/ui/internal/labwc"
)

// labwcFiles applies the settings to the target compositor: the repeat goes
// into the keyboard section of rc.xml, the layout into the XKB variables of
// the environment file next to it, then labwc reloads its configuration,
// which reads these variables again.
type labwcFiles struct{ rc string }

var (
	rcMarkers  = labwc.Markers{Begin: "<!-- osixia-atoll:keyboard -->", End: "<!-- /osixia-atoll:keyboard -->"}
	envMarkers = labwc.Markers{Begin: "# osixia-atoll:keyboard", End: "# /osixia-atoll:keyboard"}
)

var errLabwc = errors.New("Réglages du clavier indisponibles : configuration de labwc illisible.")

func (l *labwcFiles) environment() string { return filepath.Join(filepath.Dir(l.rc), "environment") }

func (l *labwcFiles) read() (Settings, error) {
	data, err := os.ReadFile(l.rc)
	if err != nil {
		return Settings{}, errLabwc
	}
	s := Defaults
	if block, found := rcMarkers.Block(string(data)); found {
		var k struct {
			RepeatRate  int `xml:"repeatRate"`
			RepeatDelay int `xml:"repeatDelay"`
		}
		if xml.Unmarshal([]byte(block), &k) != nil {
			return Settings{}, errLabwc
		}
		// A zero rate turns the repeat off; the rate shown is then the default.
		s.Repeat, s.Delay = k.RepeatRate > 0, k.RepeatDelay
		if s.Repeat {
			s.Rate = k.RepeatRate
		}
	}
	env, err := os.ReadFile(l.environment())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Settings{}, errLabwc
	}
	s.Layout = layoutOf(string(env))
	return s, nil
}

// layoutOf reads the layout from an environment file: the last assignment
// wins, as in labwc. Without one, labwc keeps the layout of its own
// environment, the XKB default otherwise.
func layoutOf(env string) string {
	vars := map[string]string{"XKB_DEFAULT_LAYOUT": os.Getenv("XKB_DEFAULT_LAYOUT"), "XKB_DEFAULT_VARIANT": os.Getenv("XKB_DEFAULT_VARIANT")}
	for _, line := range strings.Split(env, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if _, known := vars[key]; ok && known {
			vars[key] = strings.TrimSpace(value)
		}
	}
	if vars["XKB_DEFAULT_LAYOUT"] == "" {
		return "us"
	}
	return join(vars["XKB_DEFAULT_LAYOUT"], vars["XKB_DEFAULT_VARIANT"])
}

func renderRC(s Settings) string {
	rate := s.Rate
	if !s.Repeat {
		rate = 0
	}
	return fmt.Sprintf(`%s
  <keyboard>
    <repeatRate>%d</repeatRate>
    <repeatDelay>%d</repeatDelay>
  </keyboard>
  %s`, rcMarkers.Begin, rate, s.Delay, rcMarkers.End)
}

// renderEnv always sets the variant, even empty, so that a former one does
// not stay in labwc's environment.
func renderEnv(s Settings) string {
	layout, variant := split(s.Layout)
	return fmt.Sprintf("%s\nXKB_DEFAULT_LAYOUT=%s\nXKB_DEFAULT_VARIANT=%s\n%s", envMarkers.Begin, layout, variant, envMarkers.End)
}

func (l *labwcFiles) write(s Settings) error {
	data, err := os.ReadFile(l.rc)
	if err != nil {
		return errLabwc
	}
	rc, ok := rcMarkers.Set(string(data), renderRC(s), "</labwc_config>")
	if !ok {
		return errLabwc
	}
	if err := writeLayout(l.environment(), s); err != nil {
		return err
	}
	if labwc.Replace(l.rc, []byte(rc)) != nil {
		return errLabwcWrite
	}
	return labwc.Reload()
}

var errLabwcWrite = errors.New("La configuration de labwc n’a pas pu être enregistrée.")

// Prepare sets the layout before labwc opens the first keyboard. Leave its
// environment alone if neither the person nor the system has a choice.
func Prepare(rc string) error {
	return prepareLayout((&labwcFiles{rc: rc}).environment(), savedPath(), systemLayout)
}

func prepareLayout(path, saved string, system func() (string, bool)) error {
	s, ok := readSaved(saved)
	if !ok {
		s.Layout, ok = system()
		if !ok {
			return nil
		}
	}
	return writeLayout(path, s)
}

func writeLayout(path string, s Settings) error {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errLabwc
	}
	env, _ := envMarkers.Set(string(data), renderEnv(s), "")
	if labwc.Replace(path, []byte(env)) != nil {
		return errLabwcWrite
	}
	return nil
}
