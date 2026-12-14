package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/usbfiles"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// computerFiles reads the files of the keys on the computer while it holds
// the USB, the basic protection (ARCHITECTURE.md 11.6.1, « Fichiers », and
// 11.6.5): as the USB VM does (usbfiles), its partitions mounted read-only
// in a mount namespace of its own, on a thread kept for it, which the
// session does not see; never a disk the computer uses. It writes there
// too, as the USB VM (usbfiles.Store.Write), mounted for the time of a part
// only: an accepted risk of the session added to a Linux.
type computerFiles struct {
	store *usbfiles.Store
	// work runs the functions of store on the thread of the namespace,
	// started at the first need; failed tells why it could not.
	start  sync.Once
	work   chan func()
	failed error
}

// computerMounts is where the partitions are mounted, seen in the
// namespace only.
const computerMounts = "/run/osixia-atoll/key-files"

func newComputerFiles() *computerFiles {
	c := &computerFiles{}
	c.store = &usbfiles.Store{Block: "/sys/block", Dev: "/dev", Mounts: computerMounts, Skip: diskInUse, Run: c.run}
	return c
}

// run runs f on the thread of the namespace, made at the first call.
func (c *computerFiles) run(f func()) {
	c.start.Do(func() {
		ready := make(chan error)
		c.work = make(chan func())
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
			if err := os.MkdirAll(computerMounts, 0o700); err != nil {
				ready <- err
				return
			}
			ready <- nil
			for f := range c.work {
				f()
			}
		}()
		if err := <-ready; err != nil {
			log.Printf("usb: the keys of the computer not read: %v", err)
			c.failed = err
		}
	})
	if c.failed != nil {
		return
	}
	done := make(chan struct{})
	c.work <- func() {
		defer close(done)
		f()
	}
	<-done
}

var errComputerFiles = errors.New("Les clés USB ne peuvent pas être lues sur cet ordinateur.")

// ready tells whether the namespace runs.
func (c *computerFiles) ready() error {
	c.run(func() {})
	if c.failed != nil {
		return errComputerFiles
	}
	return nil
}

// Files lists the files of the keys of the computer, as usbvm.Manager.Files.
func (c *computerFiles) Files(extensions []string, maxSize uint64) ([]*usbvmv1.File, []string, error) {
	if err := c.ready(); err != nil {
		return nil, nil, err
	}
	list := c.store.List(&usbvmv1.ListFiles{Extensions: extensions, MaxSize: maxSize})
	return list.Files, list.Unreadable, nil
}

// ReadFile reads the file filePath of the key busID, at most maxSize bytes.
func (c *computerFiles) ReadFile(busID, filePath string, maxSize uint64) ([]byte, error) {
	if err := usbvm.CheckFile(busID, filePath); err != nil || maxSize > usbvm.MaxFile-1024 {
		return nil, errors.New("Ce fichier ne peut pas être lu.")
	}
	return c.content(&usbvmv1.ReadFile{BusId: busID, Path: filePath, MaxSize: maxSize}, maxSize)
}

// ReadPart reads length bytes at most of filePath from offset.
func (c *computerFiles) ReadPart(busID, filePath string, offset uint64, length uint32) ([]byte, error) {
	if err := usbvm.CheckFile(busID, filePath); err != nil || length == 0 || uint64(length) > usbvm.MaxFile-1024 {
		return nil, errors.New("Ce fichier ne peut pas être lu.")
	}
	return c.content(&usbvmv1.ReadFile{BusId: busID, Path: filePath, Offset: offset, Length: length}, uint64(length))
}

func (c *computerFiles) content(r *usbvmv1.ReadFile, max uint64) ([]byte, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	content := c.store.Read(r)
	if content.Error != "" || uint64(len(content.Data)) > max {
		return nil, errors.New("Ce fichier ne peut pas être lu. Vérifiez la clé, puis réessayez.")
	}
	return content.Data, nil
}

// diskInUse tells whether the computer uses the disk name (sda…) or one of
// its partitions: mounted anywhere, used as swap, or under another device
// (LVM, LUKS, RAID). Such a disk is never mounted for a reading, nor its
// files listed.
func diskInUse(name string) bool {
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

// NewWrite begins a writing on the key busID of the computer, as
// usbvm.Manager.NewWrite. A key given to an islet left its driver: none is
// held among those it sees.
func (c *computerFiles) NewWrite(busID, dir string) (*usbvm.Write, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	send := func(part *usbvmv1.WriteFile) (*usbvmv1.FileWritten, error) { return c.store.Write(part), nil }
	return usbvm.NewWrite(send, func() bool { return false }, busID, dir)
}
