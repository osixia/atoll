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

// preparePerson prepares only the account directory. Personal data belongs in the vault.
func preparePerson(people string, root, uid, gid int) error {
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
	return nil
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
