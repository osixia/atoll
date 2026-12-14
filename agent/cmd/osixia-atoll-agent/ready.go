package main

import (
	"errors"
	"net"
	"os"
)

// notifyReady tells systemd that the agent serves (READY=1), its socket
// listening: on our ISO, where the unit is Type=notify (system-builder,
// osixia-atoll-iso.conf), the confirmation of a new version of the system
// waits for Atoll to run, not for its mere start (ARCHITECTURE.md 13.3).
// Nothing without NOTIFY_SOCKET, as under Type=simple.
func notifyReady(iso bool, startListener net.Listener) error {
	if iso && startListener == nil {
		return errors.New("start window socket unavailable")
	}
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}
