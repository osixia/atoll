package sysvm

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// ipv6Conf holds the computer's IPv6 settings, link by link; absent when its
// kernel has no IPv6 stack, as on our ISO, started with ipv6.disable=1
// (ARCHITECTURE.md 6.0.1, « Noyau durci »).
const ipv6Conf = "/proc/sys/net/ipv6/conf"

// DisableIPv6 turns IPv6 off on the computer's link dev through write, which
// writes a setting of the kernel: the kernel would otherwise give the link a
// link-local address once up, and speak on it by itself. Without the stack
// there is nothing to turn off; any other failure, a missing link included,
// stays an error.
func DisableIPv6(dev string, write func(path, value string) error) error {
	return disableIPv6(ipv6Conf, dev, write)
}

func disableIPv6(conf, dev string, write func(path, value string) error) error {
	err := write(filepath.Join(conf, dev, "disable_ipv6"), "1")
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// The stack is known by "all", present whatever the links.
	if _, statErr := os.Stat(filepath.Join(conf, "all")); errors.Is(statErr, fs.ErrNotExist) {
		return nil
	}
	return err
}
