package input

import (
	"github.com/godbus/dbus/v5"
)

// SystemLayout gives layout to the whole computer through systemd-localed:
// the XKB layout of the files of the system (/etc/default/keyboard on
// Debian), and, converted by localed, the keymap of the console and of the
// early boot (vconsole.conf); the model and the options of the computer
// stay. osixia-atoll-agent alone calls it, on our ISO.
func SystemLayout(layout string) error {
	l, v, ok := SplitLayout(layout)
	if !ok {
		return errInvalid
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	locale := conn.Object("org.freedesktop.locale1", "/org/freedesktop/locale1")
	keep := func(name string) string {
		value, err := locale.GetProperty("org.freedesktop.locale1." + name)
		if err != nil {
			return ""
		}
		s, _ := value.Value().(string)
		return s
	}
	// layout, model, variant, options, convert, interactive.
	return locale.Call("org.freedesktop.locale1.SetX11Keyboard", 0, l, keep("X11Model"), v, keep("X11Options"), true, false).Err
}
