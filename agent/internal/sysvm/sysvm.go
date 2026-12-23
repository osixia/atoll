// Package sysvm holds what osixia-atoll-agent shares between the system VMs
// (ARCHITECTURE.md 11.6): the kernel of the distribution they run, started
// directly, hardened by its arguments.
package sysvm

// MemoryMiB is the default RAM of headless system VMs.
const MemoryMiB = 256

// NetworkMemoryMiB covers the peak while unpacking drivers and firmware.
const NetworkMemoryMiB = 512

// USBMemoryMiB leaves room for device drivers and transfers.
const USBMemoryMiB = 512

// hardened harden the kernel of the distribution the system VMs run,
// without building another (ARCHITECTURE.md 11.6.1): no unsigned module, nor
// access to the memory of the kernel; memory cleared when freed.
const hardened = "console=ttyS0 panic=-1 quiet lockdown=confidentiality module.sig_enforce=1 init_on_alloc=1 init_on_free=1 " +
	"slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off initramfs_options=size=80%"

// KernelArgs are those of the system VMs, without IPv6, which they do not
// carry.
const KernelArgs = hardened + " ipv6.disable=1"

// NetworkKernelArgs are those of the network VM, the only one with IPv6:
// toward the network alone, Osixia Atoll staying in IPv4 (ARCHITECTURE.md
// 11.6.3, « réseau qui n’offre que l’IPv6 »).
const NetworkKernelArgs = hardened

// ClockXML removes the emulated HPET, whose masked timers still wake QEMU.
// KVM clock and the other platform timers retain guest timekeeping.
const ClockXML = `<clock offset="utc"><timer name="hpet" present="no"/></clock>`
