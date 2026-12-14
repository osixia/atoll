package main

import (
	"fmt"
	"testing"
	"time"
)

func TestUSBKernelLine(t *testing.T) {
	for record, want := range map[string]string{
		"6,812,51234567,-;usb 2-1.2: new SuperSpeed USB device number 5 using xhci_hcd\n SUBSYSTEM=usb": "usb 2-1.2: new SuperSpeed USB device number 5 using xhci_hcd",
		"3,813,51234568,-;usb 1-3.4.3.1: device descriptor read/64, error -110":                         "usb 1-3.4.3.1: device descriptor read/64, error -110",
		"6,814,51234569,-;usb 2-1.2: SerialNumber: 0123456789":                                          "",
		"6,815,51234570,-;random: crng init done":                                                       "",
		"no separator": "",
	} {
		if got, ok := usbKernelLine(record); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", record, got, ok, want)
		}
	}
}

func TestKernelLimitKeepsTheLastLinesLeftOut(t *testing.T) {
	var k kernelLimit
	start := time.Unix(1000, 0)
	for i := range kernelBurst + kernelKept + 5 {
		out := k.add(fmt.Sprintf("line %d", i), start)
		if want := i < kernelBurst; (len(out) == 1) != want {
			t.Fatalf("line %d: %q", i, out)
		}
	}
	out := k.add("usb 4-1: USB disconnect", start.Add(kernelWindow))
	if len(out) != kernelKept+2 {
		t.Fatalf("%d lines, want %d: %q", len(out), kernelKept+2, out)
	}
	if want := fmt.Sprintf("%d USB messages not copied, the last %d:", kernelKept+5, kernelKept); out[0] != want {
		t.Errorf("%q, want %q", out[0], want)
	}
	if want := fmt.Sprintf("  line %d", kernelBurst+5); out[1] != want {
		t.Errorf("first kept %q, want %q", out[1], want)
	}
	if want := fmt.Sprintf("  line %d", kernelBurst+kernelKept+4); out[kernelKept] != want {
		t.Errorf("last kept %q, want %q", out[kernelKept], want)
	}
	if out[kernelKept+1] != "usb 4-1: USB disconnect" {
		t.Errorf("%q", out[kernelKept+1])
	}
}
