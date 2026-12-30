// Package sysvm holds what osixia-atoll-agent shares between the system VMs
// (ARCHITECTURE.md 11.6): the kernel of the distribution they run, started
// directly, hardened by its arguments.
package sysvm

import "github.com/osixia/atoll/contracts/sysimage"

// MemoryMiB is the default RAM of headless system VMs.
const MemoryMiB = 256

// NetworkMemoryMiB covers the peak while unpacking drivers and firmware.
const NetworkMemoryMiB = 512

// USBMemoryMiB leaves room for device drivers and transfers.
const USBMemoryMiB = 512

// The arguments of the kernel of the system VMs, and the check of their
// images, which the tool of islet creation shares for its browser.
const (
	KernelArgs        = sysimage.KernelArgs
	NetworkKernelArgs = sysimage.NetworkKernelArgs
	Manifest          = sysimage.Manifest
)

// VerifyImage checks a kernel and its initramfs before their start.
func VerifyImage(kernel, initramfs string) error { return sysimage.Verify(kernel, initramfs) }

// ClockXML removes the emulated HPET, whose masked timers still wake QEMU.
// KVM clock and the other platform timers retain guest timekeeping.
const ClockXML = `<clock offset="utc"><timer name="hpet" present="no"/></clock>`
