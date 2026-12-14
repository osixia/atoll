package logind

import (
	"context"
	"os"

	"github.com/godbus/dbus/v5"
)

// InhibitLid keeps logind from acting on the lid and the sleep keys while
// the returned file is open: no sleep of the computer, ever
// (ARCHITECTURE.md 11.1.3); osixia-atoll-agent locks instead. Closing the file
// gives them back to logind.
func InhibitLid(ctx context.Context) (*os.File, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var fd dbus.UnixFD
	err = conn.Object(service, path).CallWithContext(ctx, manager+".Inhibit", 0,
		"handle-lid-switch:handle-suspend-key:handle-hibernate-key:sleep", "Osixia Atoll",
		"L’ordinateur se verrouille au lieu de se mettre en veille.", "block").Store(&fd)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "logind-inhibit-lid"), nil
}
