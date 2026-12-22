// Package apparmor tells whether the programs of Atoll that check their
// AppArmor profile may start without it (ARCHITECTURE.md 10, « Profils
// AppArmor d’Atoll »): only in an added session, on a Linux whose AppArmor
// is off. On our ISO, never.
package apparmor

import (
	"os"
	"path/filepath"
	"strings"
)

// ISOMarker is the file the system of our ISO carries, in its /usr, which
// only root writes, and which no added session has: the programs of Atoll
// that the session or an islet account starts learn from it that they run
// on our ISO, without trusting an environment or an argument the session
// gives.
const ISOMarker = "/usr/lib/osixia-atoll/iso"

// Active tells whether AppArmor confines programs on this computer: the
// module enabled and its interface present. A Linux started with
// apparmor=0, or another security module in its place, is not.
func Active() bool { return active("/") }

func active(root string) bool {
	enabled, err := os.ReadFile(filepath.Join(root, "sys/module/apparmor/parameters/enabled"))
	if err != nil || strings.TrimSpace(string(enabled)) != "Y" {
		return false
	}
	info, err := os.Stat(filepath.Join(root, "sys/kernel/security/apparmor"))
	return err == nil && info.IsDir()
}

// OnISO tells whether this is the system of our ISO. A marker that cannot
// be read but is there counts: only its absence tells an added session.
func OnISO() bool { return onISO("/") }

func onISO(root string) bool {
	_, err := os.Lstat(filepath.Join(root, ISOMarker))
	return !os.IsNotExist(err)
}

// Waived tells whether a program of Atoll starts without its profile: in an
// added session, AppArmor off, so that the program has no AppArmor label
// either. With AppArmor on and the profile missing, or on our ISO, it
// refuses to start. A label that reads tells AppArmor on, even when a
// sandbox hides /sys from the program.
func Waived() bool { return waived("/") }

func waived(root string) bool {
	if onISO(root) || active(root) {
		return false
	}
	_, err := os.ReadFile(filepath.Join(root, "proc/self/attr/apparmor/current"))
	return err != nil
}
