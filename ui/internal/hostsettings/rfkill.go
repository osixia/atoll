package hostsettings

import (
	"errors"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
)

// rfkill events (linux/rfkill.h): idx, type, op, soft, hard.
const (
	rfkillPath          = "/dev/rfkill"
	rfkillTypeBluetooth = 2
	rfkillOpChangeAll   = 3
)

// unblockEvent lifts the soft block of every radio of a type.
func unblockEvent(radio byte) []byte {
	return []byte{0, 0, 0, 0, radio, rfkillOpChangeAll, 0, 0}
}

// unblockBluetooth lifts the soft block of the Bluetooth radios, which a
// desktop such as GNOME, or the rfkill command, leaves when it turns
// Bluetooth off: BlueZ refuses to power a blocked adapter. The session
// account may write /dev/rfkill (logind gives it access); on the product,
// the agent will do it.
func unblockBluetooth() error {
	f, err := os.OpenFile(rfkillPath, os.O_WRONLY, 0)
	if err != nil {
		return errors.New("Le Bluetooth est bloqué sur cet ordinateur et ne peut pas être débloqué.")
	}
	defer f.Close()
	if _, err := f.Write(unblockEvent(rfkillTypeBluetooth)); err != nil {
		return errors.New("Le Bluetooth est bloqué sur cet ordinateur et ne peut pas être débloqué.")
	}
	return nil
}

// powerBluetooth powers the adapter on, after lifting a soft block. BlueZ
// learns of the unblock shortly after: the first attempts may still fail.
func powerBluetooth(conn *dbus.Conn, adapter dbus.ObjectPath) error {
	if err := unblockBluetooth(); err != nil {
		return err
	}
	var err error
	for i := 0; i < 20; i++ {
		if err = setProp(conn, bluezName, adapter, bluezAdapter, "Powered", true); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return bluezError(err)
}
