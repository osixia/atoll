package vminit

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// noNewPrivileges covers every existing Go thread and all future children.
// A prctl on just the calling thread would leave the other threads exposed.
// System VM agents are built without cgo (scripts/sysvm-image.sh).
func noNewPrivileges() error {
	_, _, err := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
	if err != 0 {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	return nil
}

func protectInit() error {
	if err := noNewPrivileges(); err != nil {
		return err
	}
	// Cores can contain Wi-Fi passwords or WireGuard keys. The limit is
	// inherited by NetworkManager and the other tools of the images.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("core limit: %w", err)
	}
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

// RestrictWorker is called before reading any external byte. The worker
// already has a separate UID, an empty root and no capabilities. Modern
// Linux permits binding a new socket to an interface without CAP_NET_RAW;
// changing an existing binding remains privileged. The filter refuses raw
// sockets, other address families, new processes/namespaces, execution and
// kernel administration. It is a reduction of attack surface, not a
// replacement for the VM boundary. TSYNC includes all Go runtime threads.
func RestrictWorker() error { return RestrictProcess(WorkerUID) }

// RestrictProcess applies the same restriction to another process started
// the same way, under uid, such as the file relay of the host
// (cmd/osixia-atoll-file-relay).
func RestrictProcess(uid int) error {
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != uid || os.Getegid() != uid {
		return errors.New("worker identity was not isolated")
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return err
	}
	for _, c := range caps {
		if c.Permitted != 0 || c.Effective != 0 || c.Inheritable != 0 {
			return errors.New("worker retained capabilities")
		}
	}
	return restrictWorkerSyscalls()
}

func restrictWorkerSyscalls() error {
	if err := protectInit(); err != nil {
		return err
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 2048, Max: 2048}); err != nil {
		return fmt.Errorf("file limit: %w", err)
	}
	filter := workerFilter()
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: thread %d could not be restricted", r)
	}
	return nil
}

func workerFilter() []unix.SockFilter {
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	equal := func(value uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: value, Jt: yes, Jf: no}
	}
	ret := func(value uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: value} }
	deny := ret(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	f := []unix.SockFilter{load(4), equal(workerAuditArch, 1, 0), ret(unix.SECCOMP_RET_KILL_PROCESS), load(0)}
	for _, call := range []uint32{
		unix.SYS_SOCKETPAIR,
		unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
		unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT, unix.SYS_UNSHARE, unix.SYS_SETNS,
		unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE, unix.SYS_KEXEC_LOAD, unix.SYS_REBOOT,
		unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD, unix.SYS_IO_URING_SETUP,
		unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_OPEN_BY_HANDLE_AT,
		unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_SETREUID, unix.SYS_SETREGID, unix.SYS_SETRESUID, unix.SYS_SETRESGID,
		unix.SYS_SETFSUID, unix.SYS_SETFSGID, unix.SYS_SETGROUPS, unix.SYS_CAPSET,
	} {
		f = append(f, equal(call, 0, 1), deny)
	}
	// clone3 has pointer arguments which BPF cannot inspect. ENOSYS lets
	// libraries fall back to clone, whose flags we can check.
	f = append(f, equal(unix.SYS_CLONE3, 0, 1), ret(unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS)))
	// On AMD64, fork/vfork have their own syscalls; ARM64 uses clone.
	for _, call := range workerForkCalls {
		f = append(f, equal(call, 0, 1), deny)
	}
	f = append(f,
		equal(unix.SYS_CLONE, 0, 6), load(16),
		unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: unix.CLONE_THREAD | unix.CLONE_NEWUSER | unix.CLONE_NEWNET | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP},
		equal(unix.CLONE_THREAD, 1, 0), deny, ret(unix.SECCOMP_RET_ALLOW), load(0),
		// Only IPv4 TCP/UDP sockets. In particular, no netlink for nftables
		// or WireGuard, no packet/raw socket, vsock or new Unix IPC socket.
		equal(unix.SYS_SOCKET, 0, 8), load(16), equal(unix.AF_INET, 1, 0), deny, load(24),
		unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf},
		equal(unix.SOCK_STREAM, 2, 0), equal(unix.SOCK_DGRAM, 1, 0), deny,
		ret(unix.SECCOMP_RET_ALLOW),
	)
	return f
}
