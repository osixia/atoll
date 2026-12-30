package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"
	"time"
)

// At most kernelBurst lines per kernelWindow: a device that keeps coming
// and going must not fill the console the host keeps. Of the lines left
// out, the last kernelKept are written with their count when the window
// ends: those just before a dock that resets, which the count alone hid.
const (
	kernelBurst  = 100
	kernelWindow = time.Minute
	kernelKept   = 30
)

// kernelLimit bounds the lines copied per window.
type kernelLimit struct {
	start   time.Time
	count   int
	dropped int
	kept    []string // the last lines left out, kernelKept at most
}

// add returns the lines to write for line, read at now: the lines left out
// of the window that ends, then line itself unless the window is full.
func (k *kernelLimit) add(line string, now time.Time) []string {
	var out []string
	if now.Sub(k.start) >= kernelWindow {
		if k.dropped > 0 {
			out = append(out, fmt.Sprintf("%d USB messages not copied, the last %d:", k.dropped, len(k.kept)))
			for _, l := range k.kept {
				out = append(out, "  "+l)
			}
		}
		k.start, k.count, k.dropped, k.kept = now, 0, 0, k.kept[:0]
	}
	if k.count++; k.count > kernelBurst {
		k.dropped++
		if len(k.kept) == kernelKept {
			k.kept = append(k.kept[:0], k.kept[1:]...)
		}
		k.kept = append(k.kept, line)
		return out
	}
	return append(out, line)
}

// logKernel copies on the console what the kernel says of the USB devices,
// which the quiet start of the VM keeps from it: why a device does not
// answer, resets or leaves. Never their serial numbers; their makes and
// models included, on a console only root reads.
func logKernel() {
	f, err := os.Open("/dev/kmsg")
	if err != nil {
		log.Printf("kernel messages: %v", err)
		return
	}
	defer f.Close()
	record := make([]byte, 8192)
	var limit kernelLimit
	for {
		n, err := f.Read(record)
		if errors.Is(err, syscall.EPIPE) {
			// Overwritten before being read: on with the next one.
			continue
		}
		if err != nil {
			log.Printf("kernel messages: %v", err)
			return
		}
		line, ok := usbKernelLine(string(record[:n]))
		if !ok {
			continue
		}
		for _, l := range limit.add(line, time.Now()) {
			log.Printf("kernel: %s", l)
		}
	}
}

// usbKernelLine is the message of a record of /dev/kmsg, "level,number,time,
// flags;message" and lines of context, when it is about the USB devices,
// their hubs, their storage or their keyboards and mice, without a serial
// number.
func usbKernelLine(record string) (string, bool) {
	_, message, ok := strings.Cut(record, ";")
	if !ok {
		return "", false
	}
	message, _, _ = strings.Cut(message, "\n")
	if strings.Contains(message, "SerialNumber") {
		return "", false
	}
	for _, about := range []string{"usb ", "hub ", "xhci", "usb-storage", "uas", "mmc", "usbhid", "hid-generic", "input: ", "sd ", "scsi "} {
		if strings.Contains(message, about) {
			return message, true
		}
	}
	return "", false
}
