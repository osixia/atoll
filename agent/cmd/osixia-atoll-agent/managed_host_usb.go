package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

const managedHostUSBPrefix = "ua-atoll-host-usb-"

// hostUSBRoot is moved by tests.
var hostUSBRoot = "/sys/bus/usb/devices"

const maxHostUSBDescriptors = 18 + 65535

type hostUSBAddress struct{ bus, device int }

func parseHostUSBAddress(value string) (hostUSBAddress, error) {
	bus, device, ok := strings.Cut(value, ":")
	b, bErr := strconv.Atoi(bus)
	d, dErr := strconv.Atoi(device)
	if !ok || bErr != nil || dErr != nil || b < 1 || b > 65535 || d < 1 || d > 127 ||
		strconv.Itoa(b) != bus || strconv.Itoa(d) != device {
		return hostUSBAddress{}, errors.New("Adresse USB invalide.")
	}
	return hostUSBAddress{b, d}, nil
}

func (a hostUSBAddress) String() string { return fmt.Sprintf("%d:%d", a.bus, a.device) }
func (a hostUSBAddress) alias() string {
	return fmt.Sprintf("%s%d-%d", managedHostUSBPrefix, a.bus, a.device)
}

func parseHostUSBAlias(alias string) (hostUSBAddress, bool) {
	suffix, ok := strings.CutPrefix(alias, managedHostUSBPrefix)
	if !ok {
		return hostUSBAddress{}, false
	}
	address, err := parseHostUSBAddress(strings.Replace(suffix, "-", ":", 1))
	return address, err == nil
}

func hostUSBDevice(root string, address hostUSBAddress) (*agentv1.UsbDevice, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, agentipc.Explain("managed islet: USB", usbUnread, err)
	}
	for _, entry := range entries {
		if !usbvm.ValidBusID(entry.Name()) {
			continue
		}
		path := filepath.Join(root, entry.Name())
		number := func(file string, base, bits int) (uint64, error) {
			data, err := readSmall(filepath.Join(path, file), 4096)
			if err != nil {
				return 0, err
			}
			return strconv.ParseUint(strings.TrimSpace(string(data)), base, bits)
		}
		bus, bErr := number("busnum", 10, 16)
		device, dErr := number("devnum", 10, 8)
		if bErr != nil || dErr != nil || int(bus) != address.bus || int(device) != address.device {
			continue
		}
		vendor, vErr := number("idVendor", 16, 16)
		product, pErr := number("idProduct", 16, 16)
		class, cErr := number("bDeviceClass", 16, 8)
		if err := errors.Join(vErr, pErr, cErr); err != nil {
			return nil, agentipc.Explain("managed islet: USB", usbUnread, err)
		}
		raw, err := readSmall(filepath.Join(path, "descriptors"), maxHostUSBDescriptors)
		if err != nil {
			return nil, agentipc.Explain("managed islet: USB", usbUnread, err)
		}
		interfaces, err := managedHostUSBInterfaces(raw)
		if err != nil {
			return nil, err
		}
		serial, err := readSmall(filepath.Join(path, "serial"), 4096)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, agentipc.Explain("managed islet: USB", usbUnread, err)
		}
		d := &agentv1.UsbDevice{
			BusId: entry.Name(), VendorId: uint32(vendor), ProductId: uint32(product), DeviceClass: uint32(class),
			Serial: strings.TrimSpace(string(serial)),
		}
		kernel := &usbvmv1.Device{VendorId: d.VendorId, ProductId: d.ProductId, DeviceClass: d.DeviceClass}
		for _, i := range interfaces {
			d.Interfaces = append(d.Interfaces, &agentv1.UsbInterface{Class: uint32(i.Class), Subclass: uint32(i.Subclass), Protocol: uint32(i.Protocol)})
			kernel.Interfaces = append(kernel.Interfaces, &usbvmv1.Interface{Class: uint32(i.Class), Subclass: uint32(i.Subclass), Protocol: uint32(i.Protocol)})
		}
		d.NetworkAdapter = usbvm.IsNetworkAdapter(kernel)
		d.WifiAdapter = usbvm.IsWiFiAdapter(kernel)
		return d, nil
	}
	return nil, errUnplugged
}

// usbUnread is what the person reads when the USB devices cannot be read.
const usbUnread = "Ce périphérique ne peut pas être vérifié pour le moment. Débranchez-le, rebranchez-le, puis réessayez."

// errUnplugged is a device no longer at its address, or another in its
// place.
var errUnplugged = usbvm.ErrGone

func managedHostUSBInterfaces(raw []byte) ([]devices.Interface, error) {
	if len(raw) > maxHostUSBDescriptors {
		return nil, errors.New("Descripteurs USB trop longs.")
	}
	var interfaces []devices.Interface
	for len(raw) != 0 {
		if len(raw) < 2 || raw[0] < 2 || int(raw[0]) > len(raw) {
			return nil, errors.New("Descripteur USB incomplet.")
		}
		length := int(raw[0])
		if raw[1] == 4 {
			if length < 9 || len(interfaces) >= 256 {
				return nil, errors.New("Interfaces USB invalides.")
			}
			interfaces = append(interfaces, devices.Interface{Class: int(raw[5]), Subclass: int(raw[6]), Protocol: int(raw[7])})
		}
		raw = raw[length:]
	}
	if len(interfaces) == 0 {
		return nil, errors.New("Les fonctions de ce périphérique sont inconnues.")
	}
	return interfaces, nil
}

type managedHostdev struct {
	Type  string `xml:"type,attr"`
	Alias struct {
		Name string `xml:"name,attr"`
	} `xml:"alias"`
	Source struct {
		Address struct {
			Bus    int `xml:"bus,attr"`
			Device int `xml:"device,attr"`
		} `xml:"address"`
	} `xml:"source"`
}

func (d *managedIslet) hostUSBs(ctx context.Context) ([]hostUSBAddress, error) {
	out, err := isletVirsh(ctx, nil, "dumpxml", d.uuid)
	if err != nil {
		return nil, err
	}
	var definition struct {
		Devices []managedHostdev `xml:"devices>hostdev"`
	}
	if err := xml.Unmarshal(out, &definition); err != nil {
		return nil, agentipc.Explain("managed islet: USB", usbUnread, err)
	}
	var addresses []hostUSBAddress
	for _, dev := range definition.Devices {
		address, ok := parseHostUSBAlias(dev.Alias.Name)
		if ok && dev.Type == "usb" && address.bus == dev.Source.Address.Bus && address.device == dev.Source.Address.Device {
			addresses = append(addresses, address)
		}
	}
	return addresses, nil
}

func (d *managedIslet) hostUSB(ctx context.Context, address hostUSBAddress, device *agentv1.UsbDevice) error {
	if device == nil {
		if _, err := isletVirsh(ctx, nil, "detach-device-alias", d.uuid, address.alias(), "--live"); err != nil {
			return err
		}
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			devices, err := d.hostUSBs(ctx)
			if err != nil || !slices.Contains(devices, address) {
				return err
			}
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return agentipc.Explain("managed islet: USB", "Impossible de déconnecter ce périphérique de cet îlot.", ctx.Err())
			}
		}
	}
	definition := fmt.Sprintf(`<hostdev mode="subsystem" type="usb"><source><vendor id="0x%04x"/><product id="0x%04x"/><address bus="%d" device="%d"/></source><alias name="%s"/></hostdev>`,
		device.VendorId, device.ProductId, address.bus, address.device, address.alias())
	_, err := isletVirsh(ctx, []byte(definition), "attach-device", d.uuid, "/dev/stdin", "--live")
	return err
}

type managedUSBAccess struct {
	files    *computerFiles
	rules    *deviceRules
	access   *deviceAccess
	computer func() bool
}

func (a managedUSBAccess) allows(d *agentv1.UsbDevice, id string) error {
	if a.access.refused(d) {
		return errors.New("L’accès à ce périphérique est désactivé sur cet ordinateur.")
	}
	if reason := a.rules.refusal(d, id); reason != "" {
		return errors.New("Ce périphérique n’est pas autorisé dans cet îlot : " + reason + ".")
	}
	return nil
}

func (a managedUSBAccess) call(ctx context.Context, d *managedIslet, request *agentv1.Request) *agentv1.Response {
	result := &agentv1.Response{}
	addresses, err := d.hostUSBs(ctx)
	if err == nil && request.Action == agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB_STATE {
		for _, address := range addresses {
			result.ManagedHostUsb = append(result.ManagedHostUsb, address.String())
		}
		return result
	}
	if err == nil {
		var address hostUSBAddress
		at, mark := agentipc.CutUSBRef(request.Id)
		address, err = parseHostUSBAddress(at)
		if err == nil {
			err = a.change(ctx, d, request.Environment, address, mark, request.Enabled, addresses)
		}
	}
	if err != nil {
		result.Error = err.Error()
	}
	return result
}

func (a managedUSBAccess) change(ctx context.Context, d *managedIslet, id string, address hostUSBAddress, mark string, enabled bool, addresses []hostUSBAddress) error {
	present := slices.Contains(addresses, address)
	if !enabled {
		if present {
			device, _ := hostUSBDevice(hostUSBRoot, address)
			if err := d.hostUSB(ctx, address, nil); err != nil {
				return err
			}
			if device != nil {
				auditUSB(device, id, mdmjournal.DeviceRemoved, mdmjournal.ReasonPerson)
			}
		}
		return nil
	}
	a.rules.mu.Lock()
	defer a.rules.mu.Unlock()
	a.access.mu.Lock()
	defer a.access.mu.Unlock()
	if !a.computer() {
		return errors.New("Ce périphérique ne peut pas être utilisé dans cet îlot pour le moment. Réessayez dans un instant.")
	}
	device, err := hostUSBDevice(hostUSBRoot, address)
	if err != nil {
		return err
	}
	if mark == "" || agentipc.HostUSBMark(hostUSBRoot, device.BusId) != mark {
		return usbvm.ErrOther
	}
	if err := a.allows(device, id); err != nil {
		reason := mdmjournal.ReasonAccessOff
		if !a.access.refused(device) {
			reason = rulesReason(device)
		}
		auditUSB(device, id, mdmjournal.DeviceRefused, reason)
		return err
	}
	if present {
		return nil
	}
	// Exclude writes until libvirt has taken the device away from the
	// storage driver. Once returned, it has a new disk sequence.
	release, err := a.files.Transfer(device.BusId)
	if err != nil {
		return errors.New("Ce périphérique est encore utilisé par cet ordinateur.")
	}
	defer release()
	if err := d.hostUSB(ctx, address, device); err != nil {
		return err
	}
	attached, err := hostUSBDevice(hostUSBRoot, address)
	if err != nil || !proto.Equal(device, attached) || agentipc.HostUSBMark(hostUSBRoot, device.BusId) != mark {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
		defer cancel()
		_ = d.hostUSB(cleanup, address, nil)
		auditUSB(device, id, mdmjournal.DeviceRefused, mdmjournal.ReasonFailed)
		return errors.New("Le périphérique USB a changé pendant son attribution.")
	}
	auditUSB(device, id, mdmjournal.DeviceUsed, mdmjournal.ReasonPerson)
	return nil
}

func (a managedUSBAccess) recheck(ctx context.Context, domains map[string]*managedIslet, person string) {
	if len(domains) == 0 {
		return
	}
	a.rules.mu.Lock()
	defer a.rules.mu.Unlock()
	a.access.mu.Lock()
	defer a.access.mu.Unlock()
	for id, d := range domains {
		check, cancel := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
		addresses, err := d.hostUSBs(check)
		blocked := err != nil
		if err == nil {
			for _, address := range addresses {
				device, err := hostUSBDevice(hostUSBRoot, address)
				if err == nil && person == d.owner && a.computer() && a.allows(device, id) == nil {
					continue
				}
				d.hostUSBBlocked.Store(true)
				if err := d.hostUSB(check, address, nil); err != nil {
					log.Printf("managed islet %s: USB removal: %v", id, err)
					blocked = true
				} else if device != nil {
					auditUSB(device, id, mdmjournal.DeviceRemoved, mdmjournal.ReasonRevoked)
				}
			}
		}
		cancel()
		d.hostUSBBlocked.Store(blocked)
		if blocked {
			pause, cancel := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
			virsh, err := managedDomain(pause, id, d.uuid)
			if err == nil {
				err = pausePilotIslet(pause, virsh)
			}
			if err != nil {
				log.Printf("managed islet %s: pause after USB revocation: %v", id, err)
			}
			cancel()
		}
	}
}
