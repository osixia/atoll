package policy

import (
	"strings"
	"testing"
)

func TestComputerVPN(t *testing.T) {
	const doc = `{"computerVpn": {"value": {"name": "Siège", "endpoint": "vpn.example.org:51820",
		"serverKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowedIps": ["0.0.0.0/0"],
		"dns": ["10.8.0.1"], "addresses": ["10.8.0.12/32"]}, "imposed": true}}`
	c, err := ParseComputer([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	v := c.ComputerVPNNow()
	if v == nil || v.Endpoint != "vpn.example.org:51820" || len(v.Addresses) != 1 {
		t.Fatalf("network = %+v", v)
	}
	if (Computer{}).ComputerVPNNow() != nil {
		t.Fatal("a configuration without network gives one")
	}
	for name, bad := range map[string]string{
		"server key":  `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`,
		"no endpoint": ``,
		"address":     `224.0.0.1/32`,
		"ipv6":        `fd00::1/128`,
	} {
		d := doc
		switch name {
		case "server key":
			d = strings.Replace(d, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", bad, 1)
		case "no endpoint":
			d = strings.Replace(d, "vpn.example.org:51820", bad, 1)
		default:
			d = strings.Replace(d, "10.8.0.12/32", bad, 1)
		}
		if _, err := ParseComputer([]byte(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
