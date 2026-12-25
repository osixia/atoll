package diskimage

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const inspectChild = "OSIXIA_ATOLL_INSPECT_CHILD"
const inspectEdit = "OSIXIA_ATOLL_INSPECT_EDIT"
const inspectConvert = "OSIXIA_ATOLL_INSPECT_CONVERT"

// maxConvertParents bounds the files a conversion may read under its disk:
// those of the longest chain an islet starts on (isletdomain), each kept in
// two places at most.
const maxConvertParents = 96

const inspectParents = "OSIXIA_ATOLL_INSPECT_PARENTS"
const inspectOutputLimit = "OSIXIA_ATOLL_INSPECT_OUTPUT_LIMIT"

// Re-exec the installed program to apply restrictions in an isolated child,
// then replace it with QEMU. No thread of the interface is restricted.
func init() {
	if os.Getenv(inspectChild) != "1" {
		return
	}
	runtime.LockOSThread()
	parents, err := strconv.Atoi(os.Getenv(inspectParents))
	if os.Getenv(inspectParents) == "" {
		parents = 0
		err = nil
	}
	if err != nil || parents < 0 || parents > maxConvertParents {
		os.Exit(125)
	}
	output := -1
	var limit uint64
	if os.Getenv(inspectConvert) == "1" {
		output = 4
		limit, err = strconv.ParseUint(os.Getenv(inspectOutputLimit), 10, 64)
		if err != nil || limit == 0 || limit > 8<<40 {
			os.Exit(125)
		}
	} else if parents != 0 {
		os.Exit(125)
	}
	if err := restrictInspectorFiles(3, os.Getenv(inspectEdit) == "1", output, parents, limit); err != nil {
		fmt.Fprintln(os.Stderr, "inspection confinement:", err)
		os.Exit(125)
	}
	if err := syscall.Exec(qemuImg, append([]string{qemuImg}, os.Args[1:]...), []string{}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(125)
	}
}

func Restrict(input int, edit bool) error {
	return restrictInspectorFiles(input, edit, -1, 0, 0)
}
func restrictInspectorFiles(input int, edit bool, output, parents int, limit uint64) error {
	var maxFile uint64
	if edit {
		var st unix.Stat_t
		if err := unix.Fstat(input, &st); err != nil {
			return err
		}
		if st.Size < 0 || st.Size > 8<<40 {
			return errors.New("invalid layer size")
		}
		maxFile = uint64(st.Size) + (16 << 20)
	}
	if output >= 0 {
		maxFile = limit
	}
	for _, l := range []struct {
		resource int
		value    uint64
	}{
		{unix.RLIMIT_AS, 4 << 30}, {unix.RLIMIT_CPU, 900}, {unix.RLIMIT_NOFILE, 64}, {unix.RLIMIT_CORE, 0}, {unix.RLIMIT_FSIZE, maxFile},
	} {
		if err := unix.Setrlimit(l.resource, &unix.Rlimit{Cur: l.value, Max: l.value}); err != nil {
			return err
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	v, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return errno
	}
	if v < 3 {
		return errors.New("Landlock ABI 3 required")
	}
	rights := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE)
	attr := unix.LandlockRulesetAttr{Access_fs: rights}
	if v >= 5 {
		attr.Access_fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if v >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	fd, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return errno
	}
	defer unix.Close(int(fd))
	allow := func(file int, access uint64) error {
		rule := unix.LandlockPathBeneathAttr{Parent_fd: int32(file), Allowed_access: access}
		_, _, errno := syscall.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		if errno != 0 {
			return errno
		}
		return nil
	}
	diskRights := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE)
	if edit {
		diskRights |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if err := allow(input, diskRights); err != nil {
		return err
	}
	if output >= 0 {
		var st unix.Stat_t
		if err := unix.Fstat(output, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("invalid conversion output")
		}
		if err := allow(output, unix.LANDLOCK_ACCESS_FS_READ_FILE|unix.LANDLOCK_ACCESS_FS_WRITE_FILE|unix.LANDLOCK_ACCESS_FS_TRUNCATE); err != nil {
			return err
		}
		for fd := 5; fd < 5+parents; fd++ {
			if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
				return errors.New("invalid conversion parent")
			}
			if err := allow(fd, unix.LANDLOCK_ACCESS_FS_READ_FILE); err != nil {
				return err
			}
		}
	}
	// Only the executable, its system runtime, and harmless character devices.
	// No home directory, /run, /tmp, /proc, or session socket is admitted.
	for _, p := range []struct {
		path   string
		access uint64
	}{
		{qemuImg, unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_EXECUTE},
		{"/usr/lib", unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_EXECUTE},
		{"/lib", unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_EXECUTE},
		{"/lib64", unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_EXECUTE},
		{"/etc/ld.so.cache", unix.LANDLOCK_ACCESS_FS_READ_FILE},
		{"/usr/share/qemu", unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR},
		{"/dev/null", unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE},
		{"/dev/urandom", unix.LANDLOCK_ACCESS_FS_READ_FILE},
	} {
		f, err := unix.Open(p.path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		err = allow(f, p.access)
		unix.Close(f)
		if err != nil {
			return err
		}
	}
	if _, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return errno
	}
	return inspectorSeccomp()
}

func inspectorSeccomp() error {
	arch, ok := map[string]uint32{"amd64": 0xc000003e, "arm64": 0xc00000b7}[runtime.GOARCH]
	if !ok {
		return errors.New("unsupported inspection architecture")
	}
	load := func(off uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: off}
	}
	ret := func(v uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: v} }
	eq := func(n uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: n, Jf: 1}
	}
	const allow = 0x7fff0000
	const deny = 0x00050000 | uint32(unix.EPERM)
	const kill = 0x80000000
	p := []unix.SockFilter{load(4), {Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: arch, Jt: 1}, ret(kill), load(0)}
	if runtime.GOARCH == "amd64" {
		p = append(p, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: 0x40000000, Jf: 1}, ret(kill))
	}
	// amd64 has legacy fork/vfork syscalls in addition to clone. arm64 does not.
	if runtime.GOARCH == "amd64" {
		for _, nr := range []uint32{57, 58} {
			p = append(p, eq(nr), ret(deny))
		}
	}
	p = append(p, eq(uint32(unix.SYS_CLONE3)), ret(0x00050000|uint32(unix.ENOSYS)))
	for _, nr := range []uintptr{
		unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN,
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD, unix.SYS_PIDFD_SEND_SIGNAL,
		unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_EXECVEAT,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
		unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_BPF, unix.SYS_USERFAULTFD,
		unix.SYS_PERF_EVENT_OPEN, unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT,
	} {
		p = append(p, eq(uint32(nr)), ret(deny))
	}
	// Signals may target this process's threads, never another session process.
	p = append(p, eq(uint32(unix.SYS_TGKILL)), unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: 1}, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: 4},
		load(16), eq(uint32(os.Getpid())), ret(allow), ret(deny))
	// clone may create threads, never another process. clone3 returns ENOSYS
	// so glibc can use the filtered clone call for its normal threads.
	p = append(p, eq(uint32(unix.SYS_CLONE)), unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: 1}, ret(allow), load(16),
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: unix.CLONE_THREAD, Jt: 1}, ret(deny), ret(allow))
	prog := unix.SockFprog{Len: uint16(len(p)), Filter: &p[0]}
	_, _, errno := syscall.Syscall(unix.SYS_SECCOMP, 1, 0, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(p)
	if errno != 0 {
		return errno
	}
	return nil
}
