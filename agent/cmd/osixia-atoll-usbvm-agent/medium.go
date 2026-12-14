package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A key ejected elsewhere, on the workstation or in an islet that asked to
// eject it before it leaves, reports no medium until it is started again,
// as eject -t does: SCSI START STOP UNIT, with START and LOEJ.
const (
	sgIO          = 0x2285 // SG_IO
	sgDxferNone   = -1     // SG_DXFER_NONE
	startStopUnit = 0x1b
	loadAndStart  = 0x03
	partitionWait = time.Second
)

// sgIOHdr is struct sg_io_hdr of <scsi/sg.h> on 64-bit kernels.
type sgIOHdr struct {
	interfaceID    int32
	dxferDirection int32
	cmdLen         uint8
	mxSbLen        uint8
	iovecCount     uint16
	dxferLen       uint32
	dxferp         uintptr
	cmdp           uintptr
	sbp            uintptr
	timeout        uint32
	flags          uint32
	packID         int32
	usrPtr         uintptr
	status         uint8
	maskedStatus   uint8
	msgStatus      uint8
	sbLenWr        uint8
	hostStatus     uint16
	driverStatus   uint16
	resid          int32
	duration       uint32
	info           uint32
}

// wakeDisks starts again the disks that report no medium, then has the
// kernel read their partitions again.
func wakeDisks() {
	disks, _ := filepath.Glob("/sys/block/sd*")
	woken := false
	for _, disk := range disks {
		size, err := os.ReadFile(filepath.Join(disk, "size"))
		if err != nil || strings.TrimSpace(string(size)) != "0" {
			continue
		}
		dev := filepath.Join("/dev", filepath.Base(disk))
		if err := start(dev); err != nil {
			log.Printf("files: start %s: %v", dev, err)
			continue
		}
		woken = true
	}
	if woken {
		time.Sleep(partitionWait)
	}
}

// start sends START STOP UNIT to the disk dev, then rereads its partitions.
func start(dev string) error {
	// Without medium, the disk only opens without waiting for one.
	fd, err := unix.Open(dev, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	cdb := [6]byte{startStopUnit, 0, 0, 0, loadAndStart, 0}
	var sense [32]byte
	h := sgIOHdr{
		interfaceID:    'S',
		dxferDirection: sgDxferNone,
		cmdLen:         uint8(len(cdb)),
		mxSbLen:        uint8(len(sense)),
		cmdp:           uintptr(unsafe.Pointer(&cdb[0])),
		sbp:            uintptr(unsafe.Pointer(&sense[0])),
		timeout:        10000,
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), sgIO, uintptr(unsafe.Pointer(&h))); errno != 0 {
		return errno
	}
	if h.status != 0 || h.hostStatus != 0 || h.driverStatus != 0 {
		log.Printf("files: start %s: status %#x, host %#x, driver %#x", dev, h.status, h.hostStatus, h.driverStatus)
	}
	// The medium back, the kernel learns its size and partitions on the
	// next open; BLKRRPART reads them now.
	fd2, err := unix.Open(dev, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd2)
	return unix.IoctlSetInt(fd2, unix.BLKRRPART, 0)
}
