package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"

	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/agentipc"
)

const managedUSBPrefix = "ua-atoll-usb-"

func (d *managedIslet) attachUSB(ctx context.Context, vm *usbvm.Manager, id, bus string) error {
	if !usbvm.ValidBusID(bus) {
		return errors.New("Périphérique USB inconnu.")
	}
	if _, err := managedDomain(ctx, id, d.uuid); err != nil {
		return err
	}
	if err := vm.AttachToUID(bus, id, int(d.display.hypervisorUID)); err != nil {
		return err
	}
	present, err := d.hasUSBRedirection(ctx, bus)
	if err == nil && !present {
		definition := fmt.Sprintf(`<redirdev bus="usb" type="unix"><source mode="connect" path="%s"><reconnect enabled="yes" timeout="1"/></source><alias name="%s"/></redirdev>`, sysvm.Escape(agentipc.USBSocket(bus)), managedUSBPrefix+bus)
		_, err = sysvm.Virsh(ctx, []byte(definition), "attach-device", d.uuid, "/dev/stdin", "--live")
	}
	if err != nil {
		vm.Detach(bus)
	}
	return err
}

func (d *managedIslet) detachUSB(ctx context.Context, vm *usbvm.Manager, id, bus string) error {
	vm.Detach(bus)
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
	_, err = sysvm.Virsh(ctx, nil, "detach-device-alias", d.uuid, managedUSBPrefix+bus, "--live")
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
	out, err := sysvm.Virsh(ctx, nil, "dumpxml", d.uuid)
	if err != nil {
		return false, err
	}
	var definition struct {
		USBRedir []managedUSBRedirection `xml:"devices>redirdev"`
	}
	if err := xml.Unmarshal(out, &definition); err != nil {
		return false, err
	}
	for _, device := range definition.USBRedir {
		if device.Alias.Name == managedUSBPrefix+bus {
			if device.Source.Path != agentipc.USBSocket(bus) {
				return false, errors.New("Redirection USB de l’îlot incohérente.")
			}
			return true, nil
		}
	}
	return false, nil
}
