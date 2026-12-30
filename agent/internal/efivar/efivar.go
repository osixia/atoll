// Package efivar writes the firmware's variables through efivarfs, for
// osixia-atoll-install, which enrolls the product's Secure Boot keys
// (ARCHITECTURE.md 6.0.1), and osixia-atoll-agent, which writes dbx and db.
package efivar

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// fsImmutable is the inode flag FS_IMMUTABLE_FL.
const fsImmutable = 0x10

// What Write calls on the file system, apart for the tests.
var (
	getFlags = func(fd int) (uint32, error) { return unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS) }
	setFlags = func(fd int, flags uint32) error {
		return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, int(flags))
	}
	openWrite = func(path string) (io.WriteCloser, error) {
		return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|unix.O_NOFOLLOW, 0o644)
	}
)

// Write writes the variable of efivarfs at path, in one write of its
// attributes, little-endian, then its payload: efivarfs hands each write
// to the firmware as the whole variable. The file is never truncated
// first, which efivarfs would take as a write of its own. efivarfs keeps
// most of its existing files immutable: the flag is cleared before and
// set again after, the write failed or not. A variable absent is created.
func Write(path string, attrs uint32, payload []byte) error {
	immutable, err := clearImmutable(path)
	if err != nil {
		return fmt.Errorf("%s: unlock: %w", path, err)
	}
	err = write(path, attrs, payload)
	if immutable {
		if rerr := setImmutable(path); rerr != nil && err == nil {
			err = rerr
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// clearImmutable clears the immutable flag of an existing file, telling
// whether it had it; an absent file has nothing to clear.
func clearImmutable(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	defer f.Close()
	flags, err := getFlags(int(f.Fd()))
	if err != nil || flags&fsImmutable == 0 {
		// A file system without flags (the tests) has nothing to clear.
		return false, nil
	}
	if err := setFlags(int(f.Fd()), flags&^fsImmutable); err != nil {
		return false, err
	}
	return true, nil
}

// setImmutable sets the immutable flag again.
func setImmutable(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("lock again: %w", err)
	}
	defer f.Close()
	flags, err := getFlags(int(f.Fd()))
	if err == nil {
		err = setFlags(int(f.Fd()), flags|fsImmutable)
	}
	if err != nil {
		return fmt.Errorf("lock again: %w", err)
	}
	return nil
}

// write is the one write, without truncation.
func write(path string, attrs uint32, payload []byte) error {
	f, err := openWrite(path)
	if err != nil {
		return err
	}
	value := binary.LittleEndian.AppendUint32(make([]byte, 0, 4+len(payload)), attrs)
	value = append(value, payload...)
	n, err := f.Write(value)
	if err == nil && n != len(value) {
		err = io.ErrShortWrite
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
