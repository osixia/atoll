package usbvm

import (
	"bufio"
	"bytes"
	"context"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// networkAdapters are the network adapters known by their identity, as vendor
// << 16 | product: they often declare only functions of their own, which their
// class does not tell. Those of docks and of the usual USB adapters, for a
// kernel whose drivers are not there to read (kernelAdapters).
var networkAdapters = []uint32{
	0x0bda8152, 0x0bda8153, 0x0bda8155, 0x0bda8156, 0x0bda8157, // Realtek
	0x0b951790, 0x0b95178a, 0x0b95178b, 0x0b957720, 0x0b95772a, 0x0b95772b, // ASIX
	0x17ef3069, 0x17ef3082, 0x17ef7205, 0x17ef720c, 0x17ef7214, 0x17efa387, // Lenovo
	0x413c81ba, 0x413cb097, // Dell
	0x04e97a00, 0x05ac1402, // Samsung, Apple
}

// IsNetworkAdapter tells whether d declares a way out to a network: given to an
// environment, it would go past the firewall VM and the tunnels. The device
// declares what it is and can lie (ARCHITECTURE.md 10.4); one function is
// enough, a sound card beside it included.
func IsNetworkAdapter(d *usbvmv1.Device) bool {
	if _, known := kernelAdapters()[d.VendorId<<16|d.ProductId]; known || slices.Contains(networkAdapters, d.VendorId<<16|d.ProductId) {
		return true
	}
	return slices.ContainsFunc(d.Interfaces, func(i *usbvmv1.Interface) bool {
		switch i.Class {
		case 0x02: // Communications: Ethernet, NCM, EEM, MBIM, not serial ports.
			return slices.Contains([]uint32{0x06, 0x0c, 0x0d, 0x0e}, i.Subclass)
		case 0xe0: // Wireless: RNDIS.
			return i.Subclass == 0x01 && i.Protocol == 0x03
		case 0xef: // Miscellaneous: RNDIS over Ethernet, Wi-Fi, WiMAX, cellular.
			return i.Subclass == 0x04 && i.Protocol >= 0x01 && i.Protocol <= 0x07
		}
		return false
	})
}

// kernelAdapters are the devices the network drivers of the running kernel
// name, as vendor << 16 | product, true for a Wi-Fi driver: read once.
var kernelAdapters = sync.OnceValue(func() map[uint32]bool {
	var release unix.Utsname
	if err := unix.Uname(&release); err != nil {
		log.Printf("usbvm: network drivers: %v", err)
		return nil
	}
	dir := filepath.Join("/lib/modules", string(bytes.TrimRight(release.Release[:], "\x00")))
	adapters, err := readKernelAdapters(dir)
	if err != nil {
		log.Printf("usbvm: network drivers: %v", err)
	}
	return adapters
})

// usbAlias is a device a driver names exactly, in modules.alias; those that
// name a whole vendor go by the functions of the device instead.
var usbAlias = regexp.MustCompile(`^alias usb:v([0-9A-F]{4})p([0-9A-F]{4})d\S* (\S+)$`)

// readKernelAdapters reads, in the directory of the modules of a kernel, the
// devices of its USB network and Wi-Fi drivers.
func readKernelAdapters(dir string) (map[uint32]bool, error) {
	dep, err := os.Open(filepath.Join(dir, "modules.dep"))
	if err != nil {
		return nil, err
	}
	defer dep.Close()
	// The drivers, true for Wi-Fi.
	network := map[string]bool{}
	for lines := bufio.NewScanner(dep); lines.Scan(); {
		path, _, _ := strings.Cut(lines.Text(), ":")
		if strings.HasPrefix(path, "kernel/drivers/net/usb/") || strings.HasPrefix(path, "kernel/drivers/net/wireless/") {
			name, _, _ := strings.Cut(filepath.Base(path), ".")
			network[strings.ReplaceAll(name, "-", "_")] = strings.HasPrefix(path, "kernel/drivers/net/wireless/")
		}
	}
	aliases, err := os.Open(filepath.Join(dir, "modules.alias"))
	if err != nil {
		return nil, err
	}
	defer aliases.Close()
	adapters := map[uint32]bool{}
	lines := bufio.NewScanner(aliases)
	for lines.Scan() {
		m := usbAlias.FindStringSubmatch(lines.Text())
		if m == nil {
			continue
		}
		wifi, known := network[strings.ReplaceAll(m[3], "-", "_")]
		if !known {
			continue
		}
		vendor, _ := strconv.ParseUint(m[1], 16, 16)
		product, _ := strconv.ParseUint(m[2], 16, 16)
		id := uint32(vendor)<<16 | uint32(product)
		adapters[id] = adapters[id] || wifi
	}
	return adapters, lines.Err()
}

// IsWiFiAdapter tells whether d is a network adapter for Wi-Fi: it reaches
// neither an environment nor the network VM, which has no driver for it, and it
// stays idle in the USB VM.
func IsWiFiAdapter(d *usbvmv1.Device) bool {
	return kernelAdapters()[d.VendorId<<16|d.ProductId] || slices.ContainsFunc(d.Interfaces, func(i *usbvmv1.Interface) bool {
		return i.Class == 0xef && i.Subclass == 0x04 && i.Protocol == 0x02
	})
}

// networkRetry is how long a link waits before trying again, as the network
// VM or this VM starts again.
const networkRetry = 2 * time.Second

// networkLink is a network adapter on one of Config.NetworkSockets.
type networkLink struct {
	socket string
	cancel context.CancelFunc
}

// SetNetworkReady follows the network VM even while the USB inventory
// stays unchanged. A missing VM needs no redirection or retry timer.
func (m *Manager) SetNetworkReady(ready bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.networkReady != ready {
		m.networkReady = ready
		m.refreshNetwork()
	}
}

// The caller holds m.mu. A lent adapter stays with the computer, including
// when the network VM restarts between two inventories.
func (m *Manager) refreshNetwork() {
	if !m.connected || !m.networkReady {
		m.syncNetwork(nil)
		return
	}
	devices := m.devices
	if len(m.lendings) != 0 {
		devices = slices.DeleteFunc(slices.Clone(devices), func(d *usbvmv1.Device) bool { return m.lent(d.BusId) })
	}
	m.syncNetwork(devices)
}

// syncNetwork gives the network adapters among devices to the network VM, each
// on a free socket, and takes back those gone. The caller holds m.mu.
func (m *Manager) syncNetwork(devices []*usbvmv1.Device) {
	for busID, link := range m.networkLinks {
		if !slices.ContainsFunc(devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && IsNetworkAdapter(d) && !IsWiFiAdapter(d) }) {
			link.cancel()
			delete(m.networkLinks, busID)
			log.Printf("usbvm: %s left the network VM", busID)
		}
	}
	for _, d := range devices {
		if !IsNetworkAdapter(d) || IsWiFiAdapter(d) || m.networkLinks[d.BusId] != nil || len(m.Config.NetworkSockets) == 0 {
			continue
		}
		free := slices.IndexFunc(m.Config.NetworkSockets, func(socket string) bool {
			for _, link := range m.networkLinks {
				if link.socket == socket {
					return false
				}
			}
			return true
		})
		if free < 0 {
			log.Printf("usbvm: %s: no room left in the network VM", d.BusId)
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		if m.networkLinks == nil {
			m.networkLinks = map[string]*networkLink{}
		}
		m.networkLinks[d.BusId] = &networkLink{socket: m.Config.NetworkSockets[free], cancel: cancel}
		log.Printf("usbvm: %s given to the network VM", d.BusId)
		go m.carryNetwork(ctx, d.BusId, m.Config.NetworkSockets[free])
	}
}

// carryNetwork relays the device busID to the QEMU of the network VM without
// reading it, as long as ctx lasts, again each time one of the VMs starts
// again.
func (m *Manager) carryNetwork(ctx context.Context, busID, socket string) {
	var last string
	for ctx.Err() == nil {
		err := m.carryOnce(ctx, busID, socket)
		if err != nil && err.Error() != last {
			log.Printf("usbvm: %s to the network VM: %v", busID, err)
			last = err.Error()
		}
		select {
		case <-ctx.Done():
		case <-time.After(networkRetry):
		}
	}
}

// carryOnce opens one stream of the device to the network VM, until it ends.
// Only the QEMU of that VM listens there, in a directory of libvirt.
func (m *Manager) carryOnce(ctx context.Context, busID, socket string) error {
	var dialer net.Dialer
	qemu, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	m.mu.Lock()
	cid := m.cid
	m.mu.Unlock()
	if ctx.Err() != nil {
		qemu.Close()
		return ctx.Err()
	}
	vm, err := dialVM(cid, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Redirect{Redirect: &usbvmv1.Redirect{BusId: busID}}})
	if err != nil {
		qemu.Close()
		return err
	}
	if ctx.Err() != nil {
		qemu.Close()
		vm.Close()
		return ctx.Err()
	}
	stop := context.AfterFunc(ctx, func() { qemu.Close(); vm.Close() })
	defer stop()
	splice(qemu, vm, nil)
	return nil
}
