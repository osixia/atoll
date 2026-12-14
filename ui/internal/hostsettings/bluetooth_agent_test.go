package hostsettings

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestBluezErrorRefused(t *testing.T) {
	refusedErr := dbus.Error{Name: "org.bluez.Error.Failed", Body: []any{"br-connection-refused"}}
	if err := bluezError(refusedErr); err == nil || err.Error() != "Le périphérique a refusé. Mettez-le en mode jumelage, puis réessayez." {
		t.Fatalf("refused: %v", err)
	}
	if err := bluezError(dbus.Error{Name: "org.bluez.Error.AlreadyConnected"}); err != nil {
		t.Fatalf("already connected: %v", err)
	}
}
