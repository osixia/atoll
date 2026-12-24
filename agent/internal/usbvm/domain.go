package usbvm

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// Device is a USB device of the host given to the VM in development, while
// the host keeps its controllers (ARCHITECTURE.md 11.6.5).
type Device struct{ Vendor, Product uint16 }

// ParseDevices reads "vendor:product" pairs in hexadecimal, separated by
// commas; an empty string gives none.
func ParseDevices(s string) ([]Device, error) {
	var devices []Device
	for pair := range strings.SplitSeq(s, ",") {
		if pair = strings.TrimSpace(pair); pair == "" {
			continue
		}
		v, p, ok := strings.Cut(pair, ":")
		vendor, err1 := strconv.ParseUint(v, 16, 16)
		product, err2 := strconv.ParseUint(p, 16, 16)
		if !ok || err1 != nil || err2 != nil {
			return nil, fmt.Errorf("USB device %q: want vendor:product in hexadecimal", pair)
		}
		devices = append(devices, Device{uint16(vendor), uint16(product)})
	}
	return devices, nil
}

// Config describes the VM.
type Config struct {
	// Name of the libvirt domain.
	Name string
	// Kernel and Initramfs are the image (scripts/build-usbvm.sh).
	Kernel, Initramfs string
	// Console receives the serial console of the VM.
	Console   string
	MemoryMiB int
	Devices   []Device
	// Controllers are the USB controllers of the host the VM drives, through
	// VFIO (ARCHITECTURE.md 11.6.1): the host no longer sees their devices.
	Controllers []Controller
	// Sockets holds the sockets of the devices given to the environments
	// (agentipc.USBSockets), which belong to UID, the account of the session.
	Sockets string
	UID     int
	// AudioSockets holds the sockets of the sound cards of the VM
	// (agentipc.AudioSockets), which belong to UID too.
	AudioSockets string
	// NetworkSockets are where the QEMU of the network VM takes network
	// adapters (netvm.USBSockets); none, they stay idle in this VM.
	NetworkSockets []string
}

// DomainXML is the libvirt definition of the VM: the kernel loaded directly,
// no disk, no network, no display, a USB controller for the devices it
// receives, the port to osixia-atoll-agent, whose socket libvirt places itself, and
// vsock, where osixia-atoll-agent opens the streams of the devices it relays.
// It is destroyed, never rebooted: osixia-atoll-agent starts it again from its image.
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
    <controller type='usb' model='qemu-xhci'/>
    <controller type='virtio-serial'/>
    <channel type='unix'>
      <source mode='bind'/>
      <target type='virtio' name='%s'/>
    </channel>
    <serial type='pty'><log file='%s' append='off'/></serial>
    <vsock model='virtio'><cid auto='yes'/></vsock>
`, sysvm.Escape(c.Name), c.MemoryMiB, sysvm.Escape(c.Kernel), sysvm.Escape(c.Initramfs), sysvm.KernelArgs, sysvm.ClockXML, sysvm.USBAccount.DeviceSeclabel(), Port, sysvm.Escape(c.Console))
	// No startupPolicy='optional' here: for an unplugged device, libvirt gives
	// QEMU a usb-host without any filter, which takes whatever device it can
	// open. Manager.start leaves unplugged devices out instead.
	for _, d := range c.Devices {
		fmt.Fprintf(&b, "    <hostdev mode='subsystem' type='usb'><source><vendor id='0x%04x'/><product id='0x%04x'/></source></hostdev>\n", d.Vendor, d.Product)
	}
	// libvirt detaches a controller from the host when the VM starts and gives
	// it back when it stops.
	for _, p := range c.Controllers {
		fmt.Fprintf(&b, "    %s\n", p.Hostdev())
	}
	b.WriteString("    <memballoon model='none'/>\n  </devices>\n</domain>\n")
	return b.String()
}

// vsockCID finds, in the live definition of the VM, the vsock address
// libvirt gave it.
func vsockCID(definition []byte) (uint32, error) {
	var d struct {
		CID struct {
			Address uint32 `xml:"address,attr"`
		} `xml:"devices>vsock>cid"`
	}
	if err := xml.Unmarshal(definition, &d); err != nil {
		return 0, err
	}
	if d.CID.Address < 3 {
		return 0, fmt.Errorf("no vsock address")
	}
	return d.CID.Address, nil
}

// Controller is a USB controller of the host, a PCI device such as
// 0000:00:14.0.
type Controller = sysvm.PCI

// ParseControllers reads PCI addresses, such as 0000:00:14.0, separated by
// commas; an empty string gives none.
func ParseControllers(s string) ([]Controller, error) {
	return sysvm.ParsePCI(s, "USB controller")
}
