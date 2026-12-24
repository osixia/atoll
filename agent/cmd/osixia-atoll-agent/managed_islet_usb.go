package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/agentipc"
)

const managedUSBPrefix = "ua-atoll-usb-"

// usbAlias names the redirection of bus in the definition of an islet. libvirt
// replaces a user alias that holds a dot, which the bus of a device behind a
// hub has ("1-1.3"): the agent would then no longer know it as its own.
func usbAlias(bus string) string { return managedUSBPrefix + strings.ReplaceAll(bus, ".", "_") }

// aliasBus is the bus of a redirection named by usbAlias.
func aliasBus(alias string) (string, bool) {
	name, ok := strings.CutPrefix(alias, managedUSBPrefix)
	bus := strings.ReplaceAll(name, "_", ".")
	return bus, ok && usbvm.ValidBusID(bus)
}

// usbRelays is what attachUSB and detachUSB use of the USB VM
// (usbvm.Manager).
type usbRelays interface {
	AttachToUID(ref, environment string, uid int) error
	Camera(ref string) bool
	// DetachBecause takes the device back for reason, of mdmjournal.
	DetachBecause(ref, reason string)
}

// errComputerLocked refuses a device to an islet while locked, or whose
// attribution the lock overtook.
var errComputerLocked = errors.New("Cet ordinateur est verrouillé.")

// attachUSB gives the device ref (agentipc.USBRef) to the islet id. locked
// tells whether the lock has begun, or the vault closed: the caller checked
// it before, but it may begin while libvirt and the USB VM work. Read again
// once the redirection is in place, it takes the device back, so that
// nothing is given while locked (ARCHITECTURE.md 11.1.3); a lock that begins
// after that read finds it given before.
func (d *managedIslet) attachUSB(ctx context.Context, vm usbRelays, id, ref string, locked func() bool) error {
	bus, _ := agentipc.CutUSBRef(ref)
	if !usbvm.ValidBusID(bus) {
		return errors.New("Périphérique USB inconnu.")
	}
	if _, err := managedDomain(ctx, id, d.uuid); err != nil {
		return err
	}
	if err := vm.AttachToUID(ref, id, int(d.display.hypervisorUID)); err != nil {
		return err
	}
	present, err := d.hasUSBRedirection(ctx, bus)
	if err == nil && !present {
		err = d.redirectUSB(ctx, bus, vm.Camera(ref))
	}
	if err != nil {
		vm.DetachBecause(ref, mdmjournal.ReasonFailed)
		return err
	}
	if locked() {
		// The relay closed first, the islet gets no stream, even if its
		// redirection cannot be taken out.
		if err := d.detachUSB(ctx, vm, id, ref, mdmjournal.ReasonLocked); err != nil {
			log.Printf("managed islet: %s not taken back from %s at the lock: %v", bus, id, err)
		}
		return errComputerLocked
	}
	return nil
}

// managedUSB2Ports is the number of ports of the USB 2 controller of QEMU
// (EHCI), which the definition of an islet adds after its USB 3 controller.
const managedUSB2Ports = 6

// redirectUSB adds the redirection of bus to the islet: a webcam on a free
// port of its USB 2 controller, where its image does not break up as on the
// USB 3 one (ARCHITECTURE.md 11.6.1); the rest, or a webcam that finds none
// (islet defined without it, ports all taken), on its USB 3 controller.
func (d *managedIslet) redirectUSB(ctx context.Context, bus string, camera bool) error {
	address := ""
	if camera {
		out, err := isletVirsh(ctx, nil, "dumpxml", d.uuid)
		if err != nil {
			return err
		}
		if port := freeUSB2Port(out); port != "" {
			address = `<address type="usb" bus="1" port="` + port + `"/>`
		} else {
			log.Printf("managed islet: webcam %s on the USB 3 controller, no USB 2 port free", bus)
		}
	}
	definition := fmt.Sprintf(`<redirdev bus="usb" type="unix"><source mode="connect" path="%s"><reconnect enabled="yes" timeout="1"/></source><alias name="%s"/>%s</redirdev>`, sysvm.Escape(agentipc.USBSocket(bus)), usbAlias(bus), address)
	_, err := isletVirsh(ctx, []byte(definition), "attach-device", d.uuid, "/dev/stdin", "--live")
	return err
}

// freeUSB2Port returns the first port of the USB 2 controller (index 1,
// EHCI) that no device of the live definition holds, or "".
func freeUSB2Port(definition []byte) string {
	controller, taken := false, map[string]bool{}
	decoder := xml.NewDecoder(bytes.NewReader(definition))
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := map[string]string{}
		for _, a := range element.Attr {
			attrs[a.Name.Local] = a.Value
		}
		switch {
		case element.Name.Local == "controller" && attrs["type"] == "usb" && attrs["index"] == "1" && attrs["model"] == "ehci":
			controller = true
		case element.Name.Local == "address" && attrs["type"] == "usb" && attrs["bus"] == "1":
			// A hub behind a port ("1.2") holds that port.
			taken[strings.SplitN(attrs["port"], ".", 2)[0]] = true
		}
	}
	if !controller {
		return ""
	}
	for port := 1; port <= managedUSB2Ports; port++ {
		if p := strconv.Itoa(port); !taken[p] {
			return p
		}
	}
	return ""
}

func (d *managedIslet) detachUSB(ctx context.Context, vm usbRelays, id, ref, reason string) error {
	vm.DetachBecause(ref, reason)
	bus, _ := agentipc.CutUSBRef(ref)
	if !usbvm.ValidBusID(bus) {
		return errors.New("Périphérique USB inconnu.")
	}
	if _, err := managedDomain(ctx, id, d.uuid); err != nil {
		return err
	}
	present, err := d.hasUSBRedirection(ctx, bus)
	if err != nil || !present {
		return err
	}
	_, err = isletVirsh(ctx, nil, "detach-device-alias", d.uuid, usbAlias(bus), "--live")
	return err
}

type managedUSBRedirection struct {
	Alias struct {
		Name string `xml:"name,attr"`
	} `xml:"alias"`
	Source struct {
		Path string `xml:"path,attr"`
	} `xml:"source"`
}

func (d *managedIslet) hasUSBRedirection(ctx context.Context, bus string) (bool, error) {
	out, err := isletVirsh(ctx, nil, "dumpxml", d.uuid)
	if err != nil {
		return false, err
	}
	var definition struct {
		USBRedir []managedUSBRedirection `xml:"devices>redirdev"`
	}
	if err := xml.Unmarshal(out, &definition); err != nil {
		return false, agentipc.Explain("managed islet: USB", usbUnread, err)
	}
	for _, device := range definition.USBRedir {
		if device.Alias.Name == usbAlias(bus) {
			if device.Source.Path != agentipc.USBSocket(bus) {
				return false, errors.New("Redirection USB de l’îlot incohérente.")
			}
			return true, nil
		}
	}
	return false, nil
}
