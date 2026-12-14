package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// preparePerson makes the directory of account uid under people
// (agentipc.People, ARCHITECTURE.md 2.1), that of its person alone, and the
// space of person in it, reserved to that account when made. people is owned by
// root, given as root, and readable by all, to reach one's own directory;
// nothing in it is a link. The account owns its directory, and so what is in
// it: an existing space is left as it is, never followed nor changed. That
// space holds the islets and choices of the person in clear, without a vault;
// with one, they are in it (agentipc.Spaces). The vault required (vaultOnly),
// no space in clear is made.
func preparePerson(people string, root, uid, gid int, person string, vaultOnly bool) error {
	if err := os.MkdirAll(people, 0o755); err != nil {
		return err
	}
	if err := checkDir(people, root); err != nil {
		return err
	}
	if err := os.Chmod(people, 0o755); err != nil {
		return err
	}
	dir := filepath.Join(people, strconv.Itoa(uid))
	// Only root writes in people: what is there stays there between the
	// check and the change.
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := checkDir(dir, -1); err != nil {
		return err
	}
	// Once theirs, its rights are the person's: the agent, without
	// CAP_FOWNER, no longer changes them. Before, reserved, then given.
	if checkDir(dir, uid) != nil {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		if err := os.Lchown(dir, uid, gid); err != nil {
			return err
		}
	}
	// The vault required, no space in clear is made: one left from before
	// stays, for the interface to move it into the vault.
	if vaultOnly {
		return nil
	}
	space := filepath.Join(dir, person)
	if err := os.Mkdir(space, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		return err
	}
	// Changed for a link in between, Lchown changes the link alone.
	return os.Lchown(space, uid, gid)
}

// checkDir refuses path unless it is a directory, not a link, owned by
// owner (any with -1).
func checkDir(path string, owner int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if owner >= 0 && (!ok || int(stat.Uid) != owner) {
		return fmt.Errorf("%s is not owned by %d", path, owner)
	}
	return nil
}
