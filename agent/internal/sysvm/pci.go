package sysvm

import (
	"fmt"
	"regexp"
	"strings"
)

// PCI is a PCI device of the host given whole to a system VM, such as
// 0000:00:14.0.
type PCI struct{ Domain, Bus, Slot, Function string }

func (p PCI) String() string { return p.Domain + ":" + p.Bus + ":" + p.Slot + "." + p.Function }

// Hostdev is its libvirt definition: libvirt detaches it from the host when
// the VM starts and gives it back when it stops.
func (p PCI) Hostdev() string {
	return fmt.Sprintf("<hostdev mode='subsystem' type='pci' managed='yes'><source><address domain='0x%s' bus='0x%s' slot='0x%s' function='0x%s'/></source></hostdev>",
		p.Domain, p.Bus, p.Slot, p.Function)
}

var pciAddress = regexp.MustCompile(`^([0-9a-f]{4}):([0-9a-f]{2}):([0-1][0-9a-f])\.([0-7])$`)

// ParsePCI reads PCI addresses, such as 0000:00:14.0, separated by commas,
// of devices of kind what; an empty string gives none.
func ParsePCI(s, what string) ([]PCI, error) {
	var list []PCI
	for address := range strings.SplitSeq(s, ",") {
		if address = strings.TrimSpace(address); address == "" {
			continue
		}
		m := pciAddress.FindStringSubmatch(strings.ToLower(address))
		if m == nil {
			return nil, fmt.Errorf("%s %q: want a PCI address such as 0000:00:14.0", what, address)
		}
		list = append(list, PCI{m[1], m[2], m[3], m[4]})
	}
	return list, nil
}
