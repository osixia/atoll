package sysvm_test

import (
	"encoding/xml"
	"testing"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
)

func TestSystemDomainsDisableHPET(t *testing.T) {
	for name, definition := range map[string]string{
		"bluetooth": btvm.DomainXML(btvm.Config{}),
		"firewall":  fwvm.DomainXML(fwvm.Config{}),
		"network":   netvm.DomainXML(netvm.Config{}),
		"usb":       usbvm.DomainXML(usbvm.Config{}),
		"vpn":       vpnvm.DomainXML(vpnvm.Config{}),
	} {
		t.Run(name, func(t *testing.T) {
			var domain struct {
				Timers []struct {
					Name    string `xml:"name,attr"`
					Present string `xml:"present,attr"`
				} `xml:"clock>timer"`
			}
			if err := xml.Unmarshal([]byte(definition), &domain); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, timer := range domain.Timers {
				if timer.Name == "hpet" && timer.Present == "no" {
					found = true
				} else if timer.Present == "no" {
					t.Fatalf("another clock was disabled: %s", timer.Name)
				}
			}
			if !found {
				t.Fatal("HPET remains enabled by default")
			}
		})
	}
}
