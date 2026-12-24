package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/osixia/atoll/agent/internal/nolink"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
)

// Snapshot the computer policy in the inactive deployment. Its first boot
// must not depend on the data volume, the management server or the agent.
func writeBootTimeout(next string, computer policy.Computer) error {
	if err := computer.Validate(); err != nil {
		return err
	}
	dir, err := nolink.Dir(next)
	if err != nil {
		return err
	}
	defer func() { unix.Close(dir) }()
	for _, name := range []string{"etc", "systemd", "system", "osixia-atoll-boot-timeout.timer.d"} {
		if err := unix.Mkdirat(dir, name, 0755); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
		child, err := nolink.Beneath(dir, name, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		unix.Close(dir)
		dir = child
	}
	const tmp = ".atoll-timeout"
	if err := unix.Unlinkat(dir, tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	fd, err := unix.Openat(dir, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_WRONLY|unix.O_NOFOLLOW, 0644)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = fmt.Fprintf(f, "[Timer]\nOnBootSec=\nOnBootSec=%dmin\n", computer.BootMinutes())
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return unix.Renameat(dir, tmp, dir, "90-osixia-atoll.conf")
}
