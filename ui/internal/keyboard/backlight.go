package keyboard

import (
	"context"
	"errors"
	"time"

	"github.com/godbus/dbus/v5"
)

// upower reads and changes the keyboard backlight through UPower, on the
// system bus. A station without backlight has no such object, or a zero
// maximum.
type upower struct{}

const (
	backlightPath  = "/org/freedesktop/UPower/KbdBacklight"
	backlightIface = "org.freedesktop.UPower.KbdBacklight"
	timeout        = 5 * time.Second
)

func (upower) call(method string, args ...any) *dbus.Call {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return &dbus.Call{Err: err}
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return conn.Object("org.freedesktop.UPower", backlightPath).CallWithContext(ctx, backlightIface+"."+method, 0, args...)
}

func (u upower) read() (Backlight, error) {
	var level, max int32
	if err := u.call("GetMaxBrightness").Store(&max); err != nil || max <= 0 {
		return Backlight{}, err
	}
	if err := u.call("GetBrightness").Store(&level); err != nil {
		return Backlight{}, err
	}
	return Backlight{Present: true, Level: int(level), Max: int(max)}, nil
}

func (u upower) set(level int) error {
	if u.call("SetBrightness", int32(level)).Err != nil {
		return errors.New("Le rétroéclairage du clavier n’a pas pu être réglé.")
	}
	return nil
}
