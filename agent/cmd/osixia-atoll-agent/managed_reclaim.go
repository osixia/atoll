package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/agentipc"
)

// reclaimManaged sends the memory of a paused managed islet to the swap of
// the host, through the memory.reclaim file of the scope libvirt made for
// its QEMU in machine.slice (ARCHITECTURE.md 10.x, mise en veille). The
// kernel reclaims what it can; the islet stays paused either way.
func (d *managedIslet) reclaimManaged(id string) error {
	raw, err := readSmall(filepath.Join("/run/libvirt/qemu", agentipc.EnvironmentDomain(id)+".pid"), 32)
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return errors.New("invalid QEMU process")
	}
	// The process must be this islet's QEMU, under its own account.
	status, err := readSmall(fmt.Sprintf("/proc/%d/status", pid), 16<<10)
	if err != nil {
		return err
	}
	uid := ""
	for line := range strings.SplitSeq(string(status), "\n") {
		if fields := strings.Fields(line); len(fields) == 5 && fields[0] == "Uid:" {
			uid = fields[1]
		}
	}
	if uid != strconv.FormatUint(uint64(d.display.hypervisorUID), 10) {
		return errors.New("the process is not this islet's QEMU")
	}
	cgroups, err := readSmall(fmt.Sprintf("/proc/%d/cgroup", pid), 4096)
	if err != nil {
		return err
	}
	path := ""
	for line := range strings.SplitSeq(strings.TrimSpace(string(cgroups)), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			path = p
		}
	}
	if !strings.HasPrefix(path, "/machine.slice/") || filepath.Clean(path) != path {
		return errors.New("QEMU is not in its machine scope")
	}
	dir := filepath.Join("/sys/fs/cgroup", path)
	current, err := readSmall(filepath.Join(dir, "memory.current"), 64)
	if err != nil {
		return err
	}
	// A plain write: the poller of os.File would wait forever on the EAGAIN
	// of a partial reclaim.
	fd, err := syscall.Open(filepath.Join(dir, "memory.reclaim"), syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	_, err = syscall.Write(fd, bytes.TrimSpace(current))
	syscall.Close(fd)
	if errors.Is(err, syscall.EAGAIN) {
		left, _ := os.ReadFile(filepath.Join(dir, "memory.current"))
		log.Printf("managed islet %s: reclaim partial, %s of %s bytes left", id, bytes.TrimSpace(left), bytes.TrimSpace(current))
		return nil
	}
	return err
}
