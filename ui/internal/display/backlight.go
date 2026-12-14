package display

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/ui/internal/kernelevent"
)

// backlight reads the built-in screen brightness in sysfs and changes it
// through logind, which lets the active session do so without privileges.
// An external screen has no backlight here: it is set with its own buttons.
type backlight struct{}

var backlightRoot = "/sys/class/backlight"

const timeout = 5 * time.Second

// device is the preferred backlight: the firmware one, then the platform
// one, then a raw driver.
func device() (string, bool) {
	dirs, _ := filepath.Glob(filepath.Join(backlightRoot, "*"))
	best, rank := "", 0
	for _, dir := range dirs {
		kind, _ := os.ReadFile(filepath.Join(dir, "type"))
		r := map[string]int{"firmware": 3, "platform": 2, "raw": 1}[strings.TrimSpace(string(kind))]
		if r > rank {
			best, rank = dir, r
		}
	}
	return best, best != ""
}

func readInt(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

func levels(dir string) (value, top int, err error) {
	if value, err = readInt(filepath.Join(dir, "brightness")); err != nil {
		return 0, 0, err
	}
	if top, err = readInt(filepath.Join(dir, "max_brightness")); err != nil || top <= 0 {
		return 0, 0, errors.New("no maximum")
	}
	return value, top, nil
}

func (backlight) read() (Brightness, error) {
	dir, ok := device()
	if !ok {
		return Brightness{}, nil
	}
	value, top, err := levels(dir)
	if err != nil {
		return Brightness{}, errors.New("Luminosité de l’écran illisible.")
	}
	return Brightness{Present: true, Level: int(math.Round(float64(value) * 100 / float64(top)))}, nil
}

func (backlight) set(level int) error {
	dir, ok := device()
	if !ok {
		return errors.New("Aucun écran à luminosité réglable.")
	}
	_, top, err := levels(dir)
	if err != nil {
		return errors.New("Luminosité de l’écran illisible.")
	}
	value := max(1, int(math.Round(float64(level)*float64(top)/100)))
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return errors.New("Luminosité impossible à régler : services système indisponibles.")
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	session := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1/session/auto")
	if session.CallWithContext(ctx, "org.freedesktop.login1.Session.SetBrightness", 0, "backlight", filepath.Base(dir), uint32(value)).Err != nil {
		return errors.New("Le réglage de la luminosité est refusé pour cette session.")
	}
	return nil
}

// StepBrightness changes the brightness of the built-in screen by delta
// percent, without going down to 0, for the brightness keys under labwc.
// The interface sees the change through the kernel uevent.
func StepBrightness(delta int) error {
	b, err := backlight{}.read()
	if err != nil {
		return err
	}
	if !b.Present {
		return errors.New("Aucun écran à luminosité réglable.")
	}
	return backlight{}.set(min(max(b.Level+delta, 1), 100))
}

// watch reports the brightness changes as the kernel announces them: every
// change of a backlight, by the keys of the keyboard, the desktop or this
// interface, sends a uevent (kernelevent.Watch).
func (backlight) watch(ctx context.Context, changed func()) {
	kernelevent.Watch(ctx, isBacklight, changed)
}

// isBacklight tells whether a uevent, NUL-separated KEY=value fields after
// a header, concerns a backlight.
func isBacklight(event []byte) bool { return kernelevent.Has(event, "SUBSYSTEM=backlight") }
