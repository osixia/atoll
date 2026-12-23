package main

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOnlyViewerProfile(t *testing.T) {
	for _, label := range []string{"osixia-atoll-viewer (enforce)\n", "osixia-atoll-viewer (complain)\n"} {
		if !confined(label) {
			t.Errorf("refused %q", label)
		}
	}
	for _, label := range []string{
		"", "unconfined\n", "osixia-atoll-ui (enforce)\n", "osixia-atoll-audio (complain)\n",
		"osixia-atoll-viewer//&unconfined (enforce)\n", "osixia-atoll-viewer (enforce)\nother\n",
		"osixia-atoll-viewer (unconfined)\n", "osixia-atoll-viewer (kill)\n",
	} {
		if confined(label) {
			t.Errorf("accepted %q", label)
		}
	}
}

func TestEnvironmentKeepsOnlyTheCompositorAndLanguage(t *testing.T) {
	env := environment([]string{
		"WAYLAND_DISPLAY=wayland-0", "XDG_RUNTIME_DIR=/run/user/1000", "LANG=fr_FR.UTF-8", "LC_NUMERIC=fr_FR.UTF-8",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "HOME=/home/lucie", "DISPLAY=:0",
		"GTK_MODULES=gail:atk-bridge", "GTK_IM_MODULE=ibus", "SSH_AUTH_SOCK=/run/user/1000/ssh", "LD_PRELOAD=/tmp/x.so",
		"SPICE_MAX_CLIPBOARD=1000000", "GIO_EXTRA_MODULES=/tmp", "XDG_CONFIG_HOME=/home/lucie/.config",
		"GST_PLUGIN_PATH=/tmp", "GST_PLUGIN_PATH_1_0=/tmp", "GST_PLUGIN_SYSTEM_PATH_1_0=/usr/lib/x86_64-linux-gnu/gstreamer-1.0",
	})
	for _, want := range []string{
		"WAYLAND_DISPLAY=wayland-0", "XDG_RUNTIME_DIR=/run/user/1000", "LANG=fr_FR.UTF-8", "LC_NUMERIC=fr_FR.UTF-8",
		"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent",
		"NO_AT_BRIDGE=1", "GSETTINGS_BACKEND=memory", "GIO_USE_VFS=local", "GDK_BACKEND=wayland",
		"GST_PLUGIN_SYSTEM_PATH_1_0=/nonexistent",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("missing %s", want)
		}
	}
	seen := map[string]bool{}
	for _, value := range env {
		name, _, _ := strings.Cut(value, "=")
		if seen[name] {
			t.Errorf("%s set twice", name)
		}
		seen[name] = true
		for _, gone := range []string{"DISPLAY", "GTK_MODULES", "GTK_IM_MODULE", "SSH_AUTH_SOCK", "LD_PRELOAD", "SPICE_MAX_CLIPBOARD", "GIO_EXTRA_MODULES", "GST_PLUGIN_PATH", "GST_PLUGIN_PATH_1_0"} {
			if name == gone {
				t.Errorf("kept %s", value)
			}
		}
	}
}

// TestConfine runs the filter in a child: it holds for good.
func TestConfine(t *testing.T) {
	for _, mode := range []string{"window", "screenshot"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestConfinedChild$")
		cmd.Env = append(os.Environ(), "OSIXIA_ATOLL_VIEWER_CONFINE="+mode)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", mode, err, out)
		}
	}
}

func TestConfinedChild(t *testing.T) {
	mode := os.Getenv("OSIXIA_ATOLL_VIEWER_CONFINE")
	if mode == "" {
		t.Skip("run by TestConfine")
	}
	programs := mode == "screenshot"
	if err := confine(programs); err != nil {
		t.Fatal(err)
	}
	if nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || nnp != 1 {
		t.Errorf("no_new_privs %d, %v", nnp, err)
	}
	if fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0); err != nil {
		t.Errorf("local socket refused: %v", err)
	} else {
		unix.Close(fd)
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6, unix.AF_PACKET, unix.AF_VSOCK} {
		if _, err := unix.Socket(family, unix.SOCK_STREAM, 0); !errors.Is(err, unix.EAFNOSUPPORT) {
			t.Errorf("socket %d: %v", family, err)
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0); errno != unix.EPERM {
		t.Errorf("io_uring: %v", errno)
	}
	// The threads started later inherit the filter.
	done := make(chan error)
	go func() {
		_, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		done <- err
	}()
	if err := <-done; !errors.Is(err, unix.EAFNOSUPPORT) {
		t.Errorf("another thread: %v", err)
	}
	err := exec.Command("/bin/true").Run()
	unshared := unix.Unshare(unix.CLONE_NEWUSER)
	if !programs {
		if !errors.Is(err, unix.EPERM) {
			t.Errorf("program started: %v", err)
		}
		if !errors.Is(unshared, unix.EPERM) {
			t.Errorf("namespace: %v", unshared)
		}
	} else if err != nil {
		t.Errorf("program refused to a screenshot: %v", err)
	}
}
