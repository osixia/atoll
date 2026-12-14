// Package vaultwork is the lock that proves the end of the work done on the
// space of a person by osixia-atoll-vault (ARCHITECTURE.md 11.1.3).
//
// Each request of the service that works on the space of a person holds
// this lock shared, and hands it down to its workers and their programs
// (qemu-img) as an inherited descriptor: flock follows the open file, so
// the lock stays held until the last process that inherited it has ended.
// osixia-atoll-agent takes it exclusive while the computer is locked: obtained, no
// process of the service still works on that space, a worker left behind
// by a lost connection included; held, the service refuses new work on it
// at once, without waiting.
//
// The file is root's, in a directory of root (Dir), its name made from the
// person alone, never from a path a client gives; no link is followed.
package vaultwork

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Dir is where the locks are: /run/osixia-atoll, root's, which osixia-atoll-agent
// and the service both see.
const Dir = "/run/osixia-atoll"

// ErrLocked: osixia-atoll-agent holds the lock exclusive, the computer locked.
var ErrLocked = errors.New("the computer is locked: no work on this space")

// envFD names, for a worker, the descriptors of the shared locks it
// inherits, which it moves out of the way (Inherit).
const envFD = "OSIXIA_ATOLL_VAULT_WORK_FDS"

// keptFD is the lowest descriptor a worker moves its locks to: above those
// a program it starts receives (exec.Cmd.ExtraFiles), so that they are
// never replaced and reach that program too.
const keptFD = 64

// validPerson: lowercase letters and figures, 1 to 32, as the vault names
// its people.
func validPerson(p string) bool {
	if len(p) == 0 || len(p) > 32 {
		return false
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// Path is the lock of person in dir.
func Path(dir, person string) (string, error) {
	if !validPerson(person) {
		return "", errors.New("invalid person for the vault work lock")
	}
	return filepath.Join(dir, "vault-work-"+person+".lock"), nil
}

// open opens the lock of person, created if missing, never through a link,
// a regular file of this account alone.
func open(dir, person string) (*os.File, error) {
	path, err := Path(dir, person)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s is not a private lock file", path)
	}
	return f, nil
}

// Shares are the shared locks of one request of the service.
type Shares struct {
	files []*os.File
}

// Share takes, without waiting, the shared lock of each person: ErrLocked
// when osixia-atoll-agent holds one of them.
func Share(dir string, persons ...string) (*Shares, error) {
	persons = slices.Clone(persons)
	slices.Sort(persons)
	persons = slices.Compact(persons)
	s := &Shares{}
	for _, person := range persons {
		f, err := open(dir, person)
		if err == nil {
			err = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
			if errors.Is(err, unix.EWOULDBLOCK) {
				err = ErrLocked
			}
			if err != nil {
				f.Close()
			}
		}
		if err != nil {
			s.Close()
			return nil, err
		}
		s.files = append(s.files, f)
	}
	return s, nil
}

// Close lets the locks go, for this process; a worker that inherited them
// keeps them until it ends.
func (s *Shares) Close() error {
	if s == nil {
		return nil
	}
	var err error
	for _, f := range s.files {
		err = errors.Join(err, f.Close())
	}
	s.files = nil
	return err
}

// Pass hands the locks down to the worker cmd: after its other descriptors,
// named in its environment for Inherit. Nil or empty, nothing.
func (s *Shares) Pass(cmd *exec.Cmd) {
	if s == nil || len(s.files) == 0 {
		return
	}
	fds := make([]string, 0, len(s.files))
	for _, f := range s.files {
		fds = append(fds, strconv.Itoa(3+len(cmd.ExtraFiles)))
		cmd.ExtraFiles = append(cmd.ExtraFiles, f)
	}
	cmd.Env = append(cmd.Env, envFD+"="+strings.Join(fds, ","))
}

// Inherit, first in a worker, moves the locks Pass gave it above keptFD,
// kept across exec: every program it starts inherits them, and they stay
// held until the last of them ends. Without any, nothing.
func Inherit() error {
	value, ok := os.LookupEnv(envFD)
	if !ok {
		return nil
	}
	os.Unsetenv(envFD)
	for field := range strings.SplitSeq(value, ",") {
		fd, err := strconv.Atoi(field)
		if err != nil || fd < 3 || fd >= keptFD {
			return errors.New("invalid vault work lock descriptor")
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("invalid vault work lock descriptor")
		}
		// F_DUPFD leaves close-on-exec off on the copy.
		kept, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD, keptFD)
		if err != nil {
			return err
		}
		if _, err := unix.FcntlInt(uintptr(kept), unix.F_SETFD, 0); err != nil {
			return err
		}
		unix.Close(fd)
	}
	return nil
}

// Exclusive takes the lock of person exclusive, once every shared holder
// has let it go: no wake-up exists for a flock, so it tries again, from
// often to every two seconds, until ctx ends.
func Exclusive(ctx context.Context, dir, person string) (*os.File, error) {
	f, err := open(dir, person)
	if err != nil {
		return nil, err
	}
	wait := 50 * time.Millisecond
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			f.Close()
			return nil, err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
		wait = min(2*wait, 2*time.Second)
	}
}
