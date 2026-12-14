package desktop

import (
	"context"
	"errors"
	"os/exec"
	"time"

	"github.com/osixia/atoll/contracts/regional"
)

// SetKeyboard gives the session of the person the keyboard of the computer,
// in the settings of GNOME, which apply it at once: an XKB layout and
// variant, checked again, passed to gsettings as one argument, never through
// a shell. A desktop other than GNOME keeps its own (a known limit).
func SetKeyboard(layout, variant string) error {
	if !regional.ValidKeyboard(layout, variant) {
		return errors.New("invalid keyboard")
	}
	path, err := exec.LookPath("gsettings")
	if err != nil {
		return nil
	}
	source := layout
	if variant != "" {
		source += "+" + variant
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, path, "set", "org.gnome.desktop.input-sources", "sources", "[('xkb', '"+source+"')]").Run()
}
