package system

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Debian's libpam reads /etc/pam.d alone (Debian-PAM-MiniPolicy, bug
// #1140029), while some packages of Debian ship their PAM service in
// /usr/lib/pam.d (systemd's systemd-user, polkit's polkit-1): without it,
// user@.service, the manager of every session, fails, and no session of a
// person starts. Each such service missing from /etc/pam.d is copied there
// from the package's, at each build: the next version of the package
// brings its own, as OSTree merges /etc.

// pamVendor, pamEtc are the directories of the PAM services, in the tree.
const (
	pamVendor = "usr/lib/pam.d"
	pamEtc    = "etc/pam.d"
)

// pamServicesNeeded are the PAM services our ISO cannot start without:
// the manager of the sessions (user@.service) and those of the start
// window and of a person (session.go).
var pamServicesNeeded = []string{"systemd-user", "osixia-atoll"}

// pamCopySteps copy, in tree (a path on the computer that builds), each
// service of /usr/lib/pam.d missing from /etc/pam.d; the service already in
// /etc/pam.d stays, as libpam reads it.
func pamCopySteps(tree string) ([][]string, error) {
	vendor, err := pamServices(filepath.Join(tree, pamVendor))
	if err != nil {
		return nil, err
	}
	var steps [][]string
	for _, name := range vendor {
		if _, err := os.Lstat(filepath.Join(tree, pamEtc, name)); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		steps = append(steps, []string{"cp", "-T", "--no-preserve=ownership",
			filepath.Join(tree, pamVendor, name), filepath.Join(tree, pamEtc, name)})
	}
	return steps, nil
}

// checkPAM fails the build when a service of /usr/lib/pam.d, or one our
// ISO needs, is not in /etc/pam.d, the only place libpam reads.
func checkPAM(tree string) error {
	vendor, err := pamServices(filepath.Join(tree, pamVendor))
	if err != nil {
		return err
	}
	for _, name := range append(vendor, pamServicesNeeded...) {
		// A link is read by libpam on the system, not resolved here.
		info, err := os.Lstat(filepath.Join(tree, pamEtc, name))
		if err != nil || !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("PAM service %s missing from /%s, the only directory libpam reads", name, pamEtc)
		}
	}
	return nil
}

// pamServices are the files of dir, none if it does not exist.
func pamServices(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}
