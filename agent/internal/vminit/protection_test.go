package vminit

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// This helper is a fresh process: never restrict the test runner itself.
// Run once with CGO_ENABLED=0, as the real VM agents are built. Race tests
// also exercise the harmless filter interpreter below.
func TestWorkerProtection(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_WORKER_PROTECTION_HELPER") == "1" {
		if err := restrictWorkerSyscalls(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(42)
		}
		for _, socket := range [][3]int{
			{unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE},
			{unix.AF_PACKET, unix.SOCK_RAW, 0},
			{unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP},
			{unix.AF_UNIX, unix.SOCK_STREAM, 0},
			{unix.AF_VSOCK, unix.SOCK_STREAM, 0},
		} {
			fd, err := unix.Socket(socket[0], socket[1], socket[2])
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			if !errors.Is(err, unix.EPERM) {
				fmt.Fprintln(os.Stderr, "socket allowed", socket, err)
				os.Exit(1)
			}
		}
		if err := exec.Command("/bin/true").Run(); !errors.Is(err, unix.EPERM) {
			fmt.Fprintln(os.Stderr, "execution allowed", err)
			os.Exit(1)
		}
		// New Go threads remain available and inherit the filter.
		results := make(chan error, 24)
		for range 24 {
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				_, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM, unix.NETLINK_ROUTE)
				results <- err
			}()
		}
		for range 24 {
			if err := <-results; !errors.Is(err, unix.EPERM) {
				fmt.Fprintln(os.Stderr, "thread escaped", err)
				os.Exit(1)
			}
		}
		// Ordinary Go TCP/UDP and a first SO_BINDTODEVICE must still work
		// without giving CAP_NET_RAW to the actual worker.
		for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
			fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "lo"); err != nil {
				fmt.Fprintln(os.Stderr, "bind device", err)
				os.Exit(1)
			}
			_ = unix.Close(fd)
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = listener.Close()
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWorkerProtection$")
	cmd.Env = append(os.Environ(), "OSIXIA_ATOLL_WORKER_PROTECTION_HELPER=1")
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 42 && strings.Contains(string(out), "operation not supported") {
		t.Skip("AllThreadsSyscall requires the VM's CGO_ENABLED=0 build; run this test with it")
	}
	if err != nil {
		t.Fatalf("worker protection: %v\n%s", err, out)
	}
}
