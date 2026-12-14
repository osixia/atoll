package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
	"golang.org/x/sys/unix"
)

// carriedMark, left in a copy once complete: a copy without it was
// interrupted and starts again from an empty directory.
const carriedMark = ".carried"

// carryWorker copies, as its islet, the directory open as descriptor 3 into
// the one open as 4, or with "finish" empties 3. Everything is relative to
// these descriptors, no link followed; sockets are left behind, and the
// holes of the disks kept.
func carryWorker() error {
	if os.Geteuid() == 0 {
		return errors.New("a carry worker must never run as root")
	}
	var r vaultv1.ManagedBackup
	err := frame.Read(os.Stdin, &r, 4096, nil)
	if err == nil && (uint32(os.Geteuid()) != r.Uid || uint32(os.Getegid()) != r.Gid) {
		err = errors.New("the worker does not run as its islet")
	}
	if err == nil {
		switch r.Action {
		case "finish":
			err = emptyAt(3, 0)
		case "to-vault", "to-clear":
			err = carryTo(3, 4)
		default:
			err = errors.New("unknown carry")
		}
	}
	response := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
	if err != nil {
		response.Outcome = vaultv1.Outcome_OUTCOME_FAILED
		fmt.Fprintln(os.Stderr, err)
	}
	return frame.Write(os.Stdout, response, agentipc.MaxSize)
}

func carryTo(src, dst int) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dst, carriedMark, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return nil
	}
	if err := emptyAt(dst, 0); err != nil {
		return err
	}
	if err := copyTreeAt(src, dst, 0); err != nil {
		return err
	}
	fd, err := unix.Openat(dst, carriedMark, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	unix.Close(fd)
	return unix.Fsync(dst)
}

func names(dir int) ([]string, error) {
	fd, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	return f.Readdirnames(-1)
}

func copyTreeAt(src, dst, depth int) error {
	if depth > 8 {
		return errors.New("islet directory too deep")
	}
	list, err := names(src)
	if err != nil {
		return err
	}
	for _, name := range list {
		if name == carriedMark {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(src, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if err := unix.Mkdirat(dst, name, st.Mode&0o700|0o700); err != nil {
				return err
			}
			from, err := unix.Openat(src, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			to, err := unix.Openat(dst, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				unix.Close(from)
				return err
			}
			err = copyTreeAt(from, to, depth+1)
			unix.Close(from)
			unix.Close(to)
			if err != nil {
				return err
			}
		case unix.S_IFREG:
			if err := copyFileAt(src, dst, name, st); err != nil {
				return err
			}
		}
	}
	return unix.Fsync(dst)
}

// copyFileAt copies the data of a regular file, its holes kept.
func copyFileAt(src, dst int, name string, st unix.Stat_t) error {
	in, err := unix.Openat(src, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	from := os.NewFile(uintptr(in), name)
	defer from.Close()
	out, err := unix.Openat(dst, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(st.Mode&0o600|0o600))
	if err != nil {
		return err
	}
	to := os.NewFile(uintptr(out), name)
	defer to.Close()
	for offset := int64(0); offset < st.Size; {
		data, err := unix.Seek(in, offset, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil {
			return err
		}
		hole, err := unix.Seek(in, data, unix.SEEK_HOLE)
		if err != nil {
			return err
		}
		if _, err := io.Copy(io.NewOffsetWriter(to, data), io.NewSectionReader(from, data, hole-data)); err != nil {
			return err
		}
		offset = hole
	}
	if err := to.Truncate(st.Size); err != nil {
		return err
	}
	return to.Sync()
}

// emptyAt removes everything in the directory dir, as its owner.
func emptyAt(dir, depth int) error {
	if depth > 8 {
		return errors.New("islet directory too deep")
	}
	list, err := names(dir)
	if err != nil {
		return err
	}
	for _, name := range list {
		var st unix.Stat_t
		if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			sub, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			err = emptyAt(sub, depth+1)
			unix.Close(sub)
			if err != nil {
				return err
			}
			if err := unix.Unlinkat(dir, name, unix.AT_REMOVEDIR); err != nil {
				return err
			}
			continue
		}
		if err := unix.Unlinkat(dir, name, 0); err != nil {
			return err
		}
	}
	return nil
}
