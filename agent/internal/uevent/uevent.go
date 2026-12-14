// Package uevent tells the agents of the system VMs, and osixia-atoll-agent, of the
// events of their kernel, a device added, bound to its driver or removed, so
// that they read sysfs again when it changes rather than every second (AGENTS.md,
// « Consommation des ressources »). A message only asks for a new reading: nothing of it is used
// but its subsystem, read within its bounds, and it is taken from the kernel
// only.
package uevent

import (
	"bytes"
	"errors"

	"golang.org/x/sys/unix"
)

// Watch tells on the channel it returns, without waiting and without
// queueing more than one, of each event of the kernel for one of
// subsystems, or for any without. It runs for the life of the agent.
func Watch(subsystems ...string) (<-chan struct{}, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return nil, err
	}
	// Group 1: the events of the kernel itself; no udev runs in these VMs.
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	changed := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 8<<10)
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOBUFS) {
				// Events lost when too many came at once: one more reading.
				notify(changed)
				continue
			}
			if err != nil {
				return
			}
			if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 {
				continue
			}
			if Matches(buf[:n], subsystems) {
				notify(changed)
			}
		}
	}()
	return changed, nil
}

func notify(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// Matches tells whether the message of the kernel msg, "action@path"
// followed by KEY=value fields, each ended by a zero byte, is for one of
// subsystems; any message matches none given.
func Matches(msg []byte, subsystems []string) bool {
	if len(subsystems) == 0 {
		return true
	}
	for field := range bytes.SplitSeq(msg, []byte{0}) {
		if name, ok := bytes.CutPrefix(field, []byte("SUBSYSTEM=")); ok {
			for _, s := range subsystems {
				if string(name) == s {
					return true
				}
			}
			return false
		}
	}
	return false
}
