package desktop

import (
	"os"
	"strings"

	"github.com/osixia/atoll/contracts/regional"
)

// followComputer gives the islets the keyboard, the time zone and the time
// of this computer: the keyboard and the time zone at once and at each
// change of the keyboard, the time at their connection (by the gateway) and
// when they resume after a pause. Their service applies them, the keyboard
// to the session of the person, so that the keys typed give the same
// characters there, the time zone and the time to their clock
// (ARCHITECTURE.md 10.6). A value the islets could not apply stays here.
func (a *App) followComputer() {
	if a.Gateway == nil {
		return
	}
	a.Environments.OnResumed = a.Gateway.Resumed
	a.Keyboard.Follow(func(layout string) {
		l, v, _ := strings.Cut(layout, "+")
		if regional.ValidKeyboard(l, v) {
			a.Gateway.SetRegional(l, v, timeZone())
		}
	})
}

// timeZone is the IANA name of the time zone of this computer, that of
// /etc/localtime, empty when it cannot be told.
func timeZone() string {
	target, err := os.Readlink("/etc/localtime")
	if err != nil {
		return ""
	}
	_, zone, found := strings.Cut(target, "zoneinfo/")
	if !found || !regional.ValidTimeZone(zone) {
		return ""
	}
	return zone
}
