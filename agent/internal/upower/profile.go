package upower

import (
	"context"
	"errors"
	"time"

	"github.com/godbus/dbus/v5"
)

var profileNames = []string{"org.freedesktop.UPower.PowerProfiles", "net.hadess.PowerProfiles"}

func KnownProfile(id string) bool {
	return id == "balanced" || id == "performance" || id == "power-saver"
}

var ErrProfile = errors.New("Ce profil d’énergie n’est pas disponible sur cet ordinateur.")

// ApplyProfile never takes a bus address or a property name from a caller.
// Check the current offer and read back the result, even after a successful Set.
func ApplyProfile(ctx context.Context, id string) error {
	if !KnownProfile(id) {
		return ErrProfile
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	bus, err := dbus.SystemBus()
	if err != nil {
		return ErrProfile
	}
	for _, name := range profileNames {
		path := dbus.ObjectPath("/org/freedesktop/UPower/PowerProfiles")
		if name == "net.hadess.PowerProfiles" {
			path = "/net/hadess/PowerProfiles"
		}
		obj := bus.Object(name, path)
		var props map[string]dbus.Variant
		if obj.CallWithContext(ctx, propsIface+".GetAll", 0, name).Store(&props) != nil {
			continue
		}
		var profiles []map[string]dbus.Variant
		if props["Profiles"].Store(&profiles) != nil || len(profiles) > 32 {
			return ErrProfile
		}
		for _, p := range profiles {
			if p["Profile"].Value() != id {
				continue
			}
			if props["ActiveProfile"].Value() == id {
				return nil
			}
			var now dbus.Variant
			if obj.CallWithContext(ctx, propsIface+".Set", 0, name, "ActiveProfile", dbus.MakeVariant(id)).Err != nil ||
				obj.CallWithContext(ctx, propsIface+".Get", 0, name, "ActiveProfile").Store(&now) != nil || now.Value() != id {
				return errors.New("Le profil d’énergie n’a pas pu être appliqué.")
			}
			return nil
		}
		return ErrProfile
	}
	return ErrProfile
}
