package system

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// The programs of the tree that run with the rights of their owner or
// group, setuid or setgid (ARCHITECTURE.md 6.0.1, « Noyau durci »; BP-028
// R56, R57): as few as possible, each one known. The build takes the bit
// off those nothing on this system needs, then refuses a tree where any
// other has it, a new package or a new version of Debian bringing one.

// setuidKept are the programs that keep their bit, and why.
var setuidKept = map[string]string{
	// dbus (setuid root, group messagebus): the system bus starts the
	// services it activates by name under their own accounts.
	"/usr/lib/dbus-1.0/dbus-daemon-launch-helper": "4754",
}

// setuidDropped are the programs whose bit the build takes off: the
// accounts of the persons and the islets are userdb records of
// osixia-atoll-agent, without password nor shell (ARCHITECTURE.md 2.1),
// and no person has a shell on the computer, so none changes an account,
// a group or a password, mounts a file system or becomes root by them;
// root, the only one who would, needs no bit.
var setuidDropped = []string{
	// passwd: the account's information, shell, password, groups and
	// password expiry.
	"/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/passwd", "/usr/bin/gpasswd", "/usr/bin/chage",
	// util-linux: root's password, which is locked.
	"/usr/bin/su",
	// mount: the mounts marked user in fstab, of which there are none;
	// osixia-atoll-agent and the installer mount as root.
	"/usr/bin/mount", "/usr/bin/umount",
	// spice-client-glib-usb-acl-helper: the USB redirection of the SPICE
	// client, which osixia-atoll-viewer turns off (enable-usbredir); the
	// devices go to the islets through the USB system VM.
	"/usr/libexec/spice-client-glib-usb-acl-helper",
	// libpam-modules-bin (setgid shadow): pam_unix checks an account or a
	// password from a process that is not root; the lock screen checks the
	// unlock code through osixia-atoll-agent, never PAM, and the session
	// is opened by systemd as root.
	"/usr/sbin/unix_chkpwd",
	// fuse3 (setuid root): FUSE mounts of a process that is not root, the
	// document portal of xdg-desktop-portal, for applications installed
	// on the computer, of which there are none; the package stays, QEMU,
	// OSTree and the portal depending on it.
	"/usr/bin/fusermount3",
}

// dropSetuidSteps take the bits off setuidDropped, in the tree; chmod
// fails on a program gone, for the list to follow Debian.
func dropSetuidSteps(tree string) [][]string {
	args := []string{"chmod", "u-s,g-s", "--"}
	for _, p := range setuidDropped {
		args = append(args, filepath.Join(tree, p))
	}
	return [][]string{args}
}

// setuidListCommand lists, run at the root of the tree, its regular files
// that are setuid or setgid, with their octal mode, on the file system of
// the tree alone (not the /dev and /proc of the chroot).
var setuidListCommand = []string{"find", "/", "-xdev", "-type", "f", "-perm", "/6000", "-printf", "%m %p\n"}

// checkSetuid refuses a list of setuidListCommand that is not setuidKept,
// with the same modes.
func checkSetuid(list string) error {
	found := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(list), "\n") {
		if line == "" {
			continue
		}
		mode, path, ok := strings.Cut(line, " ")
		if !ok {
			return fmt.Errorf("setuid inventory: unexpected line %q", line)
		}
		found[path] = mode
	}
	var unexpected []string
	for path, mode := range found {
		if setuidKept[path] != mode {
			unexpected = append(unexpected, mode+" "+path)
		}
	}
	slices.Sort(unexpected)
	if len(unexpected) > 0 {
		return fmt.Errorf("setuid or setgid programs not expected in the tree (setuid.go): %s", strings.Join(unexpected, ", "))
	}
	return nil
}
