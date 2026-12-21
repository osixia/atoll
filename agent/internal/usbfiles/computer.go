package usbfiles

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// The keys read on the computer while it holds the USB, the basic
// protection (ARCHITECTURE.md 11.6.1, « Fichiers », and 11.6.5): not by
// osixia-atoll-agent, which has no right to mount, but by osixia-atoll-vault
// for the time of a task it starts (OPERATION_KEY_FILES), in a mount
// namespace of its own, on a thread kept for it, which the session does not
// see; never a disk the computer uses.

// ComputerMounts is where the partitions are mounted, seen in the
// namespace only.
const ComputerMounts = "/run/osixia-atoll/key-files"

// NewComputer gives the store of the keys of the computer, its functions run
// on a thread of a mount namespace of its own, made now.
func NewComputer() (*Store, error) {
	ready := make(chan error)
	work := make(chan func())
	go func() {
		// Never unlocked: the thread ends with the goroutine, its
		// namespace with it.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			ready <- err
			return
		}
		// Nothing mounted here goes back to the computer.
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			ready <- err
			return
		}
		if err := os.MkdirAll(ComputerMounts, 0o700); err != nil {
			ready <- err
			return
		}
		ready <- nil
		for f := range work {
			f()
		}
	}()
	if err := <-ready; err != nil {
		return nil, err
	}
	run := func(f func()) {
		done := make(chan struct{})
		work <- func() {
			defer close(done)
			f()
		}
		<-done
	}
	return &Store{Block: "/sys/block", Dev: "/dev", Mounts: ComputerMounts, Skip: DiskInUse, Run: run}, nil
}

// ServeHost answers on conn the requests of files of osixia-atoll-agent, as
// the USB VM does on its streams, one after the other, until conn ends or
// none comes within idle. Anything else than a listing, a reading or a
// writing of files ends it.
func ServeHost(conn net.Conn, s *Store, idle time.Duration) error {
	for {
		_ = conn.SetDeadline(time.Now().Add(idle))
		var request usbvmv1.HostRequest
		if err := frame.Read(conn, &request, usbvm.MaxFile, nil); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
				return nil
			}
			return err
		}
		var err error
		switch body := request.Body.(type) {
		case *usbvmv1.HostRequest_ListFiles:
			err = frame.Write(conn, s.List(body.ListFiles), usbvm.MaxFile)
		case *usbvmv1.HostRequest_ReadFile:
			err = frame.Write(conn, s.Read(body.ReadFile), usbvm.MaxFile)
		case *usbvmv1.HostRequest_WriteFile:
			err = frame.Write(conn, s.Write(body.WriteFile), usbvm.MaxFile)
		default:
			return fmt.Errorf("request %T refused", request.Body)
		}
		if err != nil {
			return err
		}
	}
}

// DiskInUse tells whether the computer uses the disk name (sda…) or one of
// its partitions: mounted anywhere, used as swap, or under another device
// (LVM, LUKS, RAID). Such a disk is never mounted for a reading, nor its
// files listed.
func DiskInUse(name string) bool {
	return diskUsed("/sys/block", "/proc/1/mountinfo", "/proc/swaps", name)
}

func diskUsed(block, mountinfo, swaps, name string) bool {
	disk := filepath.Join(block, name)
	dirs := []string{disk}
	parts, _ := filepath.Glob(filepath.Join(disk, name+"*"))
	dirs = append(dirs, parts...)
	var numbers, names []string
	for _, d := range dirs {
		holders, err := os.ReadDir(filepath.Join(d, "holders"))
		if err == nil && len(holders) > 0 {
			return true
		}
		dev, err := os.ReadFile(filepath.Join(d, "dev"))
		if err != nil {
			// Unreadable: taken as used.
			return true
		}
		numbers = append(numbers, strings.TrimSpace(string(dev)))
		names = append(names, "/dev/"+filepath.Base(d))
	}
	info, err := os.ReadFile(mountinfo)
	if err != nil {
		return true
	}
	for line := range strings.Lines(string(info)) {
		// "36 35 98:0 /mnt1 /mnt2 …": the third field is the device.
		fields := strings.Fields(line)
		if len(fields) > 2 && slices.Contains(numbers, fields[2]) {
			return true
		}
	}
	swap, err := os.ReadFile(swaps)
	if err != nil {
		return true
	}
	for line := range strings.Lines(string(swap)) {
		if fields := strings.Fields(line); len(fields) > 0 && slices.Contains(names, fields[0]) {
			return true
		}
	}
	return false
}
