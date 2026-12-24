package fetch

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Confinement of osixia-atoll-fetch, without any privilege: Ubuntu refuses user
// namespaces to an ordinary program, Landlock and seccomp need none.
//
//   - limits: memory (what it writes in, not the address space Go
//     reserves), open files, no core, files at most the size of the
//     one it writes;
//   - Landlock: no file opened, but the few the resolver of names reads; a
//     TCP connection only to port 443 (and 53, names over TCP); no signal
//     nor abstract socket outside of itself;
//   - seccomp: TCP and UDP sockets of Internet only (no socket of this
//     computer, as the session bus, nor MPTCP, which Landlock does not
//     see), no program started, no other process watched, no io_uring,
//     which seccomp would not see.
//
// Each holds for every thread, at once, and for good: no_new_privs first.

// Limits of the process.
const (
	maxMemory = 1 << 30
	maxFiles  = 32
)

// Readable are the files the resolver of names reads, followed to what they
// name; the certificates are read before the confinement.
var Readable = []string{"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"}

// Confined tells what holds once Confine returns.
type Confined struct {
	Landlock int  // its version, 0 without it
	Network  bool // only the ports given and 53
}

// Confine confines the process for good, its file to write of size at
// most fileSize already open. Without Landlock, which some systems lack,
// the rest holds: Confined says it.
func Confine(fileSize int64) (Confined, error) { return confine(fileSize, 443) }

// ConfineMDM is Confine for the exchange with the MDM: no file to write,
// connections to port instead of 443, and Landlock required for it.
func ConfineMDM(port uint16) error {
	c, err := confine(0, port)
	if err == nil && !c.Network {
		err = errors.New("network confinement unavailable")
	}
	return err
}

func confine(fileSize int64, port uint16) (Confined, error) {
	for _, l := range []struct {
		resource int
		value    uint64
	}{{unix.RLIMIT_DATA, maxMemory}, {unix.RLIMIT_NOFILE, maxFiles}, {unix.RLIMIT_CORE, 0}, {unix.RLIMIT_FSIZE, uint64(fileSize)}} {
		if err := unix.Setrlimit(l.resource, &unix.Rlimit{Cur: l.value, Max: l.value}); err != nil {
			return Confined{}, fmt.Errorf("limit %d: %w", l.resource, err)
		}
	}
	if _, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return Confined{}, fmt.Errorf("no_new_privs: %w", errno)
	}
	c, err := landlock(port)
	if err != nil {
		return Confined{}, fmt.Errorf("landlock: %w", err)
	}
	if err := seccomp(); err != nil {
		return c, fmt.Errorf("seccomp: %w", err)
	}
	return c, nil
}

// Rights Landlock handles, by version: those of a version are refused but
// for the rules.
func fsRights(version int) uint64 {
	rights := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	if version >= 2 {
		rights |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if version >= 3 {
		rights |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if version >= 5 {
		rights |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return rights
}

// landlockNetPort is struct landlock_net_port_attr.
type landlockNetPort struct {
	allowed uint64
	port    uint64
}

const landlockRuleNetPort = 2

func landlock(port uint16) (Confined, error) {
	v, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		if errors.Is(errno, syscall.ENOSYS) || errors.Is(errno, syscall.EOPNOTSUPP) {
			return Confined{}, nil
		}
		return Confined{}, errno
	}
	version := int(v)
	attr := unix.LandlockRulesetAttr{Access_fs: fsRights(version)}
	if version >= 4 {
		attr.Access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if version >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	fd, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return Confined{}, errno
	}
	defer unix.Close(int(fd))
	for _, name := range Readable {
		path, err := filepath.EvalSymlinks(name)
		if err != nil {
			continue
		}
		file, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		rule := unix.LandlockPathBeneathAttr{Allowed_access: unix.LANDLOCK_ACCESS_FS_READ_FILE, Parent_fd: int32(file)}
		_, _, errno := syscall.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		unix.Close(file)
		if errno != 0 {
			return Confined{}, fmt.Errorf("%s: %w", path, errno)
		}
	}
	if version >= 4 {
		for _, port := range []uint64{uint64(port), 53} {
			rule := landlockNetPort{allowed: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, port: port}
			if _, _, errno := syscall.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, landlockRuleNetPort, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
				return Confined{}, fmt.Errorf("port %d: %w", port, errno)
			}
		}
	}
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return Confined{}, errno
	}
	return Confined{Landlock: version, Network: version >= 4}, nil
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
	offsetArg2 = 32
)

var auditArch = map[string]uint32{"amd64": 0xc000003e, "arm64": 0xc00000b7}

// denied are the system calls osixia-atoll-fetch never makes.
var denied = []uintptr{
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
	unix.SYS_SOCKETPAIR, unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_BPF, unix.SYS_USERFAULTFD,
	unix.SYS_PERF_EVENT_OPEN, unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT, unix.SYS_PIDFD_GETFD,
}

// connecting are those that reach another address, or let one in: once
// connected, the exchange with the MDM needs none. sendto and its like
// name an address too, and may open a TCP connection by themselves.
var connecting = []uintptr{
	unix.SYS_SOCKET, unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN, unix.SYS_ACCEPT, unix.SYS_ACCEPT4,
	unix.SYS_SENDTO, unix.SYS_SENDMSG, unix.SYS_SENDMMSG,
}

// KeepConnections refuses for good any connection but those already open.
func KeepConnections() error {
	program, err := refusing(connecting)
	if err != nil {
		return err
	}
	return install(append(program, ret(seccompRetAllow)))
}

func load(offset uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
}

func ret(v uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: v} }

// equal skips the next instruction unless the value is v.
func equal(v uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: v, Jt: 0, Jf: 1}
}

// refusing begins a filter that refuses calls, the number of the call still
// loaded after them.
func refusing(calls []uintptr) ([]unix.SockFilter, error) {
	arch, ok := auditArch[runtime.GOARCH]
	if !ok {
		return nil, fmt.Errorf("no filter for %s", runtime.GOARCH)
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
	for _, nr := range calls {
		program = append(program, equal(uint32(nr)), ret(seccompRetErrno|uint32(unix.EPERM)))
	}
	return program, nil
}

func seccomp() error {
	program, err := refusing(denied)
	if err != nil {
		return err
	}
	// socket(): Internet only, TCP and UDP.
	program = append(program,
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(unix.SYS_SOCKET), Jt: 1, Jf: 0},
		ret(seccompRetAllow),
		load(offsetArg0),
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AF_INET, Jt: 2, Jf: 0},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AF_INET6, Jt: 1, Jf: 0},
		ret(seccompRetErrno|uint32(unix.EAFNOSUPPORT)),
		load(offsetArg2),
		equal(0), ret(seccompRetAllow),
		equal(unix.IPPROTO_TCP), ret(seccompRetAllow),
		equal(unix.IPPROTO_UDP), ret(seccompRetAllow),
		ret(seccompRetErrno|uint32(unix.EPROTONOSUPPORT)),
	)
	return install(program)
}

func install(program []unix.SockFilter) error {
	prog := unix.SockFprog{Len: uint16(len(program)), Filter: &program[0]}
	// Not 0 without an error: the thread that could not take the filter.
	if thread, _, errno := syscall.Syscall(unix.SYS_SECCOMP, seccompSetModeFilter, seccompFilterTsync, uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return errno
	} else if thread != 0 {
		return fmt.Errorf("thread %d not confined", thread)
	}
	runtime.KeepAlive(program)
	return nil
}
