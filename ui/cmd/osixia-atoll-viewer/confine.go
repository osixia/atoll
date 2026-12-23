package main

// The viewer decodes what the QEMU of a VM sends, 3D images included:
// untrusted. Before it reads anything, it confines itself, in addition to
// its AppArmor profile (ui/deploy/apparmor/osixia-atoll-viewer,
// ARCHITECTURE.md 11.3, « Visionneuse confinée »):
//
//   - its AppArmor profile, attached to its installed path, which it checks
//     there: without it, it refuses to start, except in an added session
//     whose Linux has AppArmor off;
//   - a reduced environment: neither the session bus, nor accessibility,
//     input methods, GIO modules of the desktop, settings of the session,
//     nor the directories of the person;
//   - no_new_privs, and a seccomp filter: no other program started, no
//     namespace, no other process watched, no io_uring, no socket but
//     local ones. The same for every window: an islet, the captive portal,
//     the browser of the islet builder.

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/osixia/atoll/contracts/apparmor"
	"golang.org/x/sys/unix"
)

const (
	// profile is the AppArmor profile of the viewer, attached to installed.
	profile   = "osixia-atoll-viewer"
	installed = "/usr/libexec/osixia-atoll/osixia-atoll-viewer"
	// nowhere is a directory that does not exist: the directories of the
	// person are never read.
	nowhere = "/nonexistent"
)

// confined accepts the Atoll profile alone, in complain mode while it is
// observed, never another, unconfined or stacked.
func confined(label string) bool {
	return label == profile+" (enforce)\n" || label == profile+" (complain)\n"
}

// requireProfile refuses to start the installed viewer outside its
// profile: AppArmor off on our ISO, profile not loaded, or started by a
// program that keeps its own (ix). A development copy, which the profile
// does not attach, only says so; so does the viewer of an added session on
// a Linux whose AppArmor is off, which osixia-atoll-agent signals as an
// anomaly (apparmor.Waived).
func requireProfile() error {
	label, err := os.ReadFile("/proc/self/attr/apparmor/current")
	if err == nil && confined(string(label)) {
		return nil
	}
	if exe, _ := os.Executable(); exe != installed {
		fmt.Fprintf(os.Stderr, "osixia-atoll-viewer: development copy, outside its AppArmor profile (%s)\n", strings.TrimSpace(string(label)))
		return nil
	}
	if apparmor.Waived() {
		fmt.Fprintln(os.Stderr, "osixia-atoll-viewer: AppArmor off in an added session, started without its profile")
		return nil
	}
	return fmt.Errorf("expected the AppArmor profile %s, not %q", profile, strings.TrimSpace(string(label)))
}

// environment keeps of the environment of the session what the viewer
// needs, to reach the compositor in the language of the person, and sets
// GTK, GIO and Mesa to work without the session: no D-Bus (an address that
// leads nowhere, so that GLib neither finds the bus of the session nor
// starts one), no accessibility, no input method of the session (the
// default one of GTK on Wayland), no GIO module of the desktop, settings in memory, no shader cache, no directory of the person.
//
// GStreamer finds no module: neither sound nor compressed video goes
// through SPICE. spice-gtk would otherwise load them all, looking for
// video decoders, and join the sound server of the session to give its
// volume to the guest, enable-audio off or not.
func environment(env []string) []string {
	kept := []string{}
	for _, value := range env {
		name, _, _ := strings.Cut(value, "=")
		switch {
		case name == "WAYLAND_DISPLAY", name == "XDG_RUNTIME_DIR", name == "LANG", name == "LANGUAGE",
			strings.HasPrefix(name, "LC_"):
			kept = append(kept, value)
		}
	}
	return append(kept,
		"PATH=/usr/bin:/bin",
		"HOME="+nowhere,
		"XDG_CONFIG_HOME="+nowhere,
		"XDG_DATA_HOME="+nowhere,
		"XDG_CACHE_HOME="+nowhere,
		"XDG_STATE_HOME="+nowhere,
		"GDK_BACKEND=wayland",
		"DBUS_SESSION_BUS_ADDRESS=unix:path="+nowhere,
		"NO_AT_BRIDGE=1",
		"GIO_USE_VFS=local",
		"GIO_USE_VOLUME_MONITOR=unix",
		"GSETTINGS_BACKEND=memory",
		"MESA_SHADER_CACHE_DISABLE=true",
		"GST_PLUGIN_SYSTEM_PATH_1_0="+nowhere,
	)
}

// reduceEnvironment replaces the environment of the process, which the C
// libraries read, before GTK starts.
func reduceEnvironment() error {
	env := environment(os.Environ())
	os.Clearenv()
	for _, value := range env {
		name, v, _ := strings.Cut(value, "=")
		if err := os.Setenv(name, v); err != nil {
			return err
		}
	}
	return nil
}

// The seccomp filter, as classic BPF over struct seccomp_data.
const (
	seccompRetAllow       = 0x7fff0000
	seccompRetErrno       = 0x00050000
	seccompRetKillProcess = 0x80000000
	seccompSetModeFilter  = 1
	seccompFilterTsync    = 1
	x32Bit                = 0x40000000

	offsetNr   = 0
	offsetArch = 4
	offsetArg0 = 16 // its low half, on these little-endian machines
)

var auditArch = map[string]uint32{"amd64": 0xc000003e, "arm64": 0xc00000b7}

// denied are the system calls the viewer never makes.
var denied = []uintptr{
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_BPF, unix.SYS_USERFAULTFD,
	unix.SYS_PERF_EVENT_OPEN, unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT,
	unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
}

// programsDenied refuse another program and a namespace. gdk-pixbuf, from
// version 2.44, decodes and writes images in sandboxed programs of glycin,
// started under bwrap: the windows therefore draw no image (main.go), and
// only --screenshot, in development, which writes a PNG file, goes without
// this part of the filter.
var programsDenied = []uintptr{
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_UNSHARE, unix.SYS_SETNS,
	unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
}

// namespaces are the flags of clone that make a namespace.
const namespaces = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET

// filter is the seccomp program; unless programs, it includes
// programsDenied, clone3 (whose flags seccomp cannot read: glibc then falls
// back to clone) and the namespace flags of clone.
func filter(programs bool) ([]unix.SockFilter, error) {
	arch, ok := auditArch[runtime.GOARCH]
	if !ok {
		return nil, fmt.Errorf("no filter for %s", runtime.GOARCH)
	}
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	ret := func(v uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: v} }
	// equal skips the next instruction unless the value is v.
	equal := func(v uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: v, Jt: 0, Jf: 1}
	}
	program := []unix.SockFilter{
		load(offsetArch),
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: arch, Jt: 1, Jf: 0},
		ret(seccompRetKillProcess),
		load(offsetNr),
	}
	if runtime.GOARCH == "amd64" {
		program = append(program,
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: x32Bit, Jt: 0, Jf: 1},
			ret(seccompRetKillProcess))
	}
	list := denied
	if !programs {
		list = append(append([]uintptr{}, denied...), programsDenied...)
		program = append(program, equal(uint32(unix.SYS_CLONE3)), ret(seccompRetErrno|uint32(unix.ENOSYS)))
		// clone(): no namespace.
		program = append(program,
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(unix.SYS_CLONE), Jt: 0, Jf: 4},
			load(offsetArg0),
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: namespaces, Jt: 0, Jf: 1},
			ret(seccompRetErrno|uint32(unix.EPERM)),
			ret(seccompRetAllow),
		)
	}
	for _, nr := range list {
		program = append(program, equal(uint32(nr)), ret(seccompRetErrno|uint32(unix.EPERM)))
	}
	// socket(): local sockets only, and netlink, which GLib reads the
	// state of the network with.
	program = append(program,
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(unix.SYS_SOCKET), Jt: 1, Jf: 0},
		ret(seccompRetAllow),
		load(offsetArg0),
		equal(unix.AF_UNIX), ret(seccompRetAllow),
		equal(unix.AF_NETLINK), ret(seccompRetAllow),
		ret(seccompRetErrno|uint32(unix.EAFNOSUPPORT)),
	)
	return program, nil
}

// confine sets no_new_privs and the seccomp filter on every thread of the
// process, for good: the filter, synchronized on all threads, carries
// no_new_privs to them, and the threads started later inherit both. cgo
// forbids AllThreadsSyscall: the calling thread sets no_new_privs for
// itself before installing the filter. programs leaves the other programs,
// for --screenshot alone.
func confine(programs bool) error {
	program, err := filter(programs)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(program)), Filter: &program[0]}
	if _, _, errno := syscall.Syscall(unix.SYS_SECCOMP, seccompSetModeFilter, seccompFilterTsync, uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	runtime.KeepAlive(program)
	return nil
}
