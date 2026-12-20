package keyboard

import (
	"context"
	"encoding/json"
	"github.com/osixia/atoll/contracts/strictjson"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/personal"
)

// The working copy of the configuration of labwc is made again at each
// opening of the session (ui/deploy/session): the choice of the person
// is kept apart, in their own settings, and applied again at the start of
// the interface. Without a choice, the layout of the Linux the session is
// added to, read from systemd-localed and never changed.

// savedPath is where the choice is kept, beside the screens (displays.json).
func savedPath() string { return filepath.Join(personal.Dir(), "keyboard.json") }

// maxSaved bounds the file read back.
const maxSaved = 4 << 10

// xkbName is what an XKB layout or variant may be: it goes into the
// environment file of labwc, one assignment a line.
var (
	xkbLayout  = regexp.MustCompile(`^[a-z]{2,8}$`)
	xkbVariant = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// wellFormed tells whether layout is "layout" or "layout+variant" with XKB
// names only.
func wellFormed(layout string) bool {
	l, v, hasVariant := strings.Cut(layout, "+")
	return xkbLayout.MatchString(l) && (!hasVariant || xkbVariant.MatchString(v))
}

// readSaved reads the choice kept at path, strictly; false without one or
// with one that is not well formed.
func readSaved(path string) (Settings, bool) {
	if path == "" {
		return Settings{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return Settings{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSaved+1))
	if err != nil || len(data) > maxSaved {
		return Settings{}, false
	}
	var s Settings
	if strictjson.Unmarshal(data, &s) != nil || !wellFormed(s.Layout) || !repeatValid(s) {
		return Settings{}, false
	}
	return s, true
}

func writeSaved(path string, s Settings) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return labwc.Replace(path, data)
}

// systemLayout reads the layout of the computer from systemd-localed: its
// first layout and variant, as the keyboard settings of the Linux set them;
// false without localed or with names that are not XKB ones.
func systemLayout() (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return "", false
	}
	defer conn.Close()
	locale := conn.Object("org.freedesktop.locale1", "/org/freedesktop/locale1")
	var props map[string]dbus.Variant
	if err := locale.CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, "org.freedesktop.locale1").Store(&props); err != nil {
		return "", false
	}
	read := func(name string) string {
		s, _ := props[name].Value().(string)
		first, _, _ := strings.Cut(s, ",")
		return strings.TrimSpace(first)
	}
	layout := join(read("X11Layout"), read("X11Variant"))
	return layout, wellFormed(layout)
}
