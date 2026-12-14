package updater

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/osixia/atoll/contracts/regional"
)

// zoneinfo is where the time zones of the system are.
const zoneinfo = "/usr/share/zoneinfo"

// setTimeZone sets the time zone of the islet to that of the computer, as
// root, for the session which may not (ARCHITECTURE.md 10.6): an IANA name
// that holds, a regular file under zoneinfo, given to timedatectl as one
// argument, never through a shell. Already in force, nothing changes.
func setTimeZone(zone string) error {
	if !regional.ValidTimeZone(zone) {
		return errRefused
	}
	path := filepath.Join(zoneinfo, zone)
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return errRefused
	}
	if current, err := os.Readlink("/etc/localtime"); err == nil && filepath.Clean(current) == path {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "timedatectl", "set-timezone", zone).Run()
}

// SetTimeZone asks the system part of the guest service for the time zone
// zone, from the session.
func SetTimeZone(ctx context.Context, zone string) error {
	if !regional.ValidTimeZone(zone) {
		return errRefused
	}
	return Control(ctx, timeZoneRequest(zone))
}

// drift is the difference from the time of the computer under which the
// clock stays as it is: the message took a moment to arrive.
const drift = time.Second

// setTime sets the clock of the islet to the time of the computer, as root,
// for the session which may not: a time within bounds, given to timedated,
// the time synchronization of the islet being off (the bases turn it off).
func setTime(unixMillis int64) error {
	if !regional.ValidTime(unixMillis) {
		return errRefused
	}
	want := time.UnixMilli(unixMillis)
	if time.Until(want).Abs() < drift {
		return nil
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return conn.Object("org.freedesktop.timedate1", "/org/freedesktop/timedate1").CallWithContext(ctx, "org.freedesktop.timedate1.SetTime", 0, want.UnixMicro(), false, false).Err
}

// SetTime asks the system part of the guest service for the time of the
// computer, from the session.
func SetTime(ctx context.Context, unixMillis int64) error {
	if !regional.ValidTime(unixMillis) {
		return errRefused
	}
	return Control(ctx, timeRequest(unixMillis))
}
