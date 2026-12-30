package sysvm_test

import (
	"encoding/xml"
	"testing"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/convertvm"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
)

// libvirt adds a USB controller to a definition that says nothing of it: the
// VMs that have no use for one refuse it.
func TestSystemDomainsWithoutUSB(t *testing.T) {
	for name, definition := range map[string]string{
		"bluetooth":  btvm.DomainXML(btvm.Config{}),
		"conversion": convertvm.DomainXML("convert", "/k", "/i", "/o", sysvm.ConvertAccount(0)),
		"firewall":   fwvm.DomainXML(fwvm.Config{}),
		"vpn":        vpnvm.DomainXML(vpnvm.Config{}),
	} {
		t.Run(name, func(t *testing.T) {
			var domain struct {
				Controllers []struct {
					Type  string `xml:"type,attr"`
					Model string `xml:"model,attr"`
				} `xml:"devices>controller"`
			}
			if err := xml.Unmarshal([]byte(definition), &domain); err != nil {
				t.Fatal(err)
			}
			refused := false
			for _, c := range domain.Controllers {
				if c.Type != "usb" {
					continue
				}
				if c.Model != "none" {
					t.Fatalf("USB controller %q", c.Model)
				}
				refused = true
			}
			if !refused {
				t.Fatal("USB controller added by libvirt")
			}
		})
	}
}
