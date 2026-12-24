// Package btvm is the Bluetooth system VM (ARCHITECTURE.md 11.6.4): BlueZ
// and the Bluetooth stack of a kernel, away from the host, which no longer
// decodes what comes over the radio. The adapter stays on a USB controller
// of the USB VM, which relays its raw HCI packets through osixia-atoll-agent.
//
// osixia-atoll-agent starts it with --btvm-image and keeps it running while it runs;
// the USB VM sends it the adapter instead of the host. osixia-atoll-agent drives
// it: pairing, sound and input (ARCHITECTURE.md 11.6.4).
package btvm

import (
	"fmt"
	"strings"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// Port is the virtio-serial port between the agent of the VM and osixia-atoll-agent.
const Port = "net.osixia.atoll.btvm"

// MaxFrame bounds the frames of the VM.
const MaxFrame = 256 << 10

// Config describes the VM.
type Config struct {
	// Name of the libvirt domain.
	Name string
	// Kernel and Initramfs are the image (scripts/build-btvm.sh).
	Kernel, Initramfs string
	// Console receives the serial console of the VM.
	Console   string
	MemoryMiB int
	// AudioSockets holds the sockets of the sound of the audio devices
	// (audio.go), which belong to UID, the account of the session.
	AudioSockets string
	UID          int
}

// DomainXML is the libvirt definition of the VM: the kernel loaded directly,
// no disk, no network, no display, no device of the host; the port to
// osixia-atoll-agent, whose socket libvirt places itself, and vsock, where
// osixia-atoll-agent will open the streams of the adapter, the sound and the input.
// It is destroyed, never rebooted: osixia-atoll-agent starts it again from its
// image.
func DomainXML(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<domain type='kvm'>
  <name>%s</name>
  <memory unit='MiB'>%d</memory>
  <vcpu>1</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <kernel>%s</kernel>
    <initrd>%s</initrd>
    <cmdline>%s</cmdline>
  </os>
  <features><acpi/></features>
  %s
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <on_crash>destroy</on_crash>
  %s
  <devices>
    <controller type='usb' model='none'/>
    <controller type='virtio-serial'/>
    <channel type='unix'>
      <source mode='bind'/>
      <target type='virtio' name='%s'/>
    </channel>
    <serial type='pty'><log file='%s' append='off'/></serial>
    <vsock model='virtio'><cid auto='yes'/></vsock>
    <memballoon model='none'/>
  </devices>
</domain>
`, sysvm.Escape(c.Name), c.MemoryMiB, sysvm.Escape(c.Kernel), sysvm.Escape(c.Initramfs), sysvm.KernelArgs, sysvm.ClockXML, sysvm.BluetoothAccount.Seclabel(), Port, sysvm.Escape(c.Console))
	return b.String()
}

// AudioPort is the vsock port of the VM where osixia-atoll-agent brings the sound
// played on an audio device (AudioStream), raw: AudioRate samples a second,
// 16 bits little-endian, AudioChannels channels, as the sound cards of the
// USB VM.
const (
	AudioPort     = 3242
	AudioRate     = 48000
	AudioChannels = 2
)

// InputPort is the vsock port of the VM where osixia-atoll-agent reads the
// keyboards and mice of the Bluetooth devices, as those of the USB VM
// (internal/vminput, the messages of usbvmproto), each named by the address
// of its device.
const InputPort = 3243
