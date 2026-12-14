// Package portals keeps GTK 4 away from the desktop portals.
package portals

import (
	"os"
	"strings"
)

// Disable keeps GTK 4 from asking the desktop portals for its settings at
// its start: the session of Osixia Atoll runs none, and GTK waits 25 s for
// each of three of them before showing anything (7 novembre 2026). The
// interface takes nothing from them: its theme, its fonts and its files are
// its own. It must run before Wails starts GTK; the processes the interface
// starts, its bars among them, inherit it.
func Disable() {
	flags := os.Getenv("GDK_DEBUG")
	if strings.Contains(flags, "no-portals") {
		return
	}
	if flags != "" {
		flags += ","
	}
	_ = os.Setenv("GDK_DEBUG", flags+"no-portals")
}
