package main

import (
	"strings"
	"testing"
)

// A webcam takes the first port of the USB 2 controller left free, a hub
// holding its port; none without that controller or with its ports taken.
func TestFreeUSB2Port(t *testing.T) {
	const controllers = `<controller type='usb' index='0' model='qemu-xhci' ports='15'/><controller type='usb' index='1' model='ehci'/>`
	for name, c := range map[string]struct{ devices, want string }{
		"empty":         {controllers, "1"},
		"USB 3 taken":   {controllers + `<input type='tablet' bus='usb'><address type='usb' bus='0' port='1'/></input>`, "1"},
		"first taken":   {controllers + `<redirdev bus='usb' type='unix'><address type='usb' bus='1' port='1'/></redirdev>`, "2"},
		"behind a hub":  {controllers + `<hub type='usb'><address type='usb' bus='1' port='1'/></hub><redirdev><address type='usb' bus='1' port='1.1'/></redirdev>`, "2"},
		"all taken":     {controllers + `<a><address type='usb' bus='1' port='1'/></a><a><address type='usb' bus='1' port='2'/></a><a><address type='usb' bus='1' port='3'/></a><a><address type='usb' bus='1' port='4'/></a><a><address type='usb' bus='1' port='5'/></a><a><address type='usb' bus='1' port='6'/></a>`, ""},
		"no controller": {`<controller type='usb' index='0' model='qemu-xhci' ports='15'/>`, ""},
		"other model":   {`<controller type='usb' index='1' model='qemu-xhci'/>`, ""},
		"unreadable":    {`<controller type='usb' index='1' model='ehci'`, ""},
	} {
		if got := freeUSB2Port([]byte(`<domain><devices>` + c.devices + `</devices></domain>`)); got != c.want {
			t.Errorf("%s: port %q, want %q", name, got, c.want)
		}
	}
}

// A device behind a hub keeps an alias libvirt accepts, and its bus comes
// back from it; an alias of another device or form is not ours.
func TestUSBAlias(t *testing.T) {
	for _, bus := range []string{"1-6", "1-1.3.5", "2-1.4"} {
		alias := usbAlias(bus)
		if strings.Contains(alias, ".") {
			t.Errorf("alias %q of %s holds a dot", alias, bus)
		}
		if got, ok := aliasBus(alias); !ok || got != bus {
			t.Errorf("aliasBus(%q) = %q, %v, want %s", alias, got, ok, bus)
		}
	}
	for _, alias := range []string{"redir0", "ua-atoll-usb-", "ua-atoll-usb-1-1_", "ua-atoll-usb-../x", "ua-other-1-6"} {
		if bus, ok := aliasBus(alias); ok {
			t.Errorf("aliasBus(%q) = %q, accepted", alias, bus)
		}
	}
}
