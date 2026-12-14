package main

import (
	"bytes"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/usbdev"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// Requests of <sound/asound.h>, for the structures below.
const (
	ioctlElemList = 0xc0505510 // _IOWR('U', 0x10, struct snd_ctl_elem_list)
	ioctlElemRead = 0xc4c85512 // _IOWR('U', 0x12, struct snd_ctl_elem_value)
	maxControls   = 256
)

// ctlElemID is struct snd_ctl_elem_id.
type ctlElemID struct {
	numid, iface, device, subdevice uint32
	name                            [44]byte
	index                           uint32
}

// ctlElemList is struct snd_ctl_elem_list on 64-bit kernels.
type ctlElemList struct {
	offset, space, used, count uint32
	pids                       uintptr
	reserved                   [50]byte
	_                          [6]byte
}

// ctlElemValue is struct snd_ctl_elem_value on 64-bit kernels.
type ctlElemValue struct {
	id       ctlElemID
	indirect uint32
	_        uint32
	value    [128]int64
	reserved [128]byte
}

// withJacks leaves out the speaker or the microphone of a sound card whose
// jacks say nothing is plugged in, such as the audio jack of a dock without
// headset: the computer shows only what can sound. A card without jack
// control is left as it is.
func withJacks(devices []*usbvmv1.Device) {
	for _, d := range devices {
		if !d.Playback && !d.Capture {
			continue
		}
		playback, capture := usbdev.AudioPCMs("/sys/bus/usb/devices", d.BusId)
		pcms := append(playback, capture...)
		var card int
		if len(pcms) == 0 {
			continue
		}
		if _, err := fmt.Sscanf(pcms[0], "pcmC%d", &card); err != nil {
			continue
		}
		playKnown, playPlugged, recordKnown, recordPlugged := jacks(card)
		if playKnown && !playPlugged {
			d.Playback = false
		}
		if recordKnown && !recordPlugged {
			d.Capture = false
		}
	}
}

// jacks reads the jack controls of the card: whether it has some for its
// outputs and its inputs, and whether something is plugged in one of them.
func jacks(card int) (playKnown, playPlugged, recordKnown, recordPlugged bool) {
	fd, err := unix.Open(fmt.Sprintf("/dev/snd/controlC%d", card), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	ioctl := func(request uintptr, arg unsafe.Pointer) bool {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(arg))
		return errno == 0
	}
	var list ctlElemList
	if !ioctl(ioctlElemList, unsafe.Pointer(&list)) || list.count == 0 {
		return
	}
	ids := make([]ctlElemID, min(list.count, maxControls))
	list.space, list.pids = uint32(len(ids)), uintptr(unsafe.Pointer(&ids[0]))
	if !ioctl(ioctlElemList, unsafe.Pointer(&list)) {
		return
	}
	for _, id := range ids[:min(list.used, uint32(len(ids)))] {
		name := string(bytes.TrimRight(id.name[:], "\x00"))
		if !strings.HasSuffix(name, " Jack") {
			continue
		}
		value := ctlElemValue{id: id}
		if !ioctl(ioctlElemRead, unsafe.Pointer(&value)) {
			continue
		}
		plugged := value.value[0] != 0
		if strings.Contains(name, "Mic") || strings.Contains(name, "Input") {
			recordKnown, recordPlugged = true, recordPlugged || plugged
		} else {
			playKnown, playPlugged = true, playPlugged || plugged
		}
	}
	return
}
