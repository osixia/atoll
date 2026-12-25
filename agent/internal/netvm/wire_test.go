package netvm

import (
	"strings"
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

func config() *netvmv1.Config {
	return &netvmv1.Config{Generation: 1, WifiEnabled: true, Connections: []*netvmv1.Connection{
		{Id: "a1b2c3d4e5f6", Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "correct horse"},
		{Id: "0a0b0c0d0e0f", Ssid: []byte("Gare"), Security: netvmv1.Security_SECURITY_OPEN},
		{Id: "111111111111", Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Enterprise: &netvmv1.Enterprise{
			Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "camille", Password: "secret", Domain: "radius.exemple.fr"}},
	}, EthernetDisabled: []string{"52:54:00:12:34:56"}, PortalUrl: "http://portal.exemple.fr/test", PortalAnswer: "ok"}
}

func TestValidateConfig(t *testing.T) {
	if err := ValidateConfig(config()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*netvmv1.Config){
		"identifier":           func(c *netvmv1.Config) { c.Connections[0].Id = "../x" },
		"same identifier":      func(c *netvmv1.Config) { c.Connections[1].Id = c.Connections[0].Id },
		"same network":         func(c *netvmv1.Config) { c.Connections[1].Ssid = c.Connections[0].Ssid },
		"long name":            func(c *netvmv1.Config) { c.Connections[0].Ssid = make([]byte, 33) },
		"no name":              func(c *netvmv1.Config) { c.Connections[0].Ssid = nil },
		"short password":       func(c *netvmv1.Config) { c.Connections[0].Password = "1234567" },
		"password not UTF-8":   func(c *netvmv1.Config) { c.Connections[0].Password = "mot de pass\xe9" },
		"accents past 63":      func(c *netvmv1.Config) { c.Connections[0].Password = strings.Repeat("é", 32) },
		"control in password":  func(c *netvmv1.Config) { c.Connections[0].Password = "password\n" },
		"64 not hexadecimal":   func(c *netvmv1.Config) { c.Connections[0].Password = strings.Repeat("z", 64) },
		"password when open":   func(c *netvmv1.Config) { c.Connections[1].Password = "password" },
		"no security":          func(c *netvmv1.Config) { c.Connections[1].Security = netvmv1.Security_SECURITY_UNSPECIFIED },
		"unsupported security": func(c *netvmv1.Config) { c.Connections[1].Security = netvmv1.Security_SECURITY_UNSUPPORTED },
		"WPA3 when open":       func(c *netvmv1.Config) { c.Connections[1].Wpa3 = true },
		"no account":           func(c *netvmv1.Config) { c.Connections[2].Enterprise = nil },
		"no method":            func(c *netvmv1.Config) { c.Connections[2].Enterprise.Method = 0 },
		"no identity":          func(c *netvmv1.Config) { c.Connections[2].Enterprise.Identity = " " },
		"domain without dot":   func(c *netvmv1.Config) { c.Connections[2].Enterprise.Domain = "radius" },
		"domain with option":   func(c *netvmv1.Config) { c.Connections[2].Enterprise.Domain = "radius.fr\nca_cert=/x" },
		"card":                 func(c *netvmv1.Config) { c.EthernetDisabled = []string{"52:54:00:12:34:5G"} },
		"card in upper case":   func(c *netvmv1.Config) { c.EthernetDisabled = []string{"52:54:00:AB:34:56"} },
		"multicast card":       func(c *netvmv1.Config) { c.EthernetDisabled = []string{"01:00:5e:00:00:01"} },
		"HTTPS portal":         func(c *netvmv1.Config) { c.PortalUrl = "https://portal.exemple.fr/" },
		"portal without reply": func(c *netvmv1.Config) { c.PortalAnswer = "" },
		"reply without portal": func(c *netvmv1.Config) { c.PortalUrl = "" },
	} {
		c := config()
		change(c)
		if err := ValidateConfig(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	many := config()
	for len(many.Connections) <= MaxConnections {
		many.Connections = append(many.Connections, many.Connections[1])
	}
	if err := ValidateConfig(many); err == nil {
		t.Error("too many connections accepted")
	}
}

func status() *netvmv1.Status {
	return &netvmv1.Status{Generation: 1,
		Wifi: &netvmv1.Wifi{Present: true, Enabled: true, Networks: []*netvmv1.Network{
			{Ssid: []byte("Maison"), Signal: 80, Security: netvmv1.Security_SECURITY_PERSONAL},
			{Ssid: []byte{0xff, 0x00}, Signal: 20, Security: netvmv1.Security_SECURITY_UNSUPPORTED},
		}},
		Ethernet:     []*netvmv1.Ethernet{{Mac: "52:54:00:12:34:56", Carrier: true, Enabled: true}},
		Active:       &netvmv1.Active{Connection: "a1b2c3d4e5f6", State: netvmv1.ActiveState_ACTIVE_STATE_CONNECTED},
		Refused:      []string{"0a0b0c0d0e0f"},
		Uplink:       &netvmv1.Uplink{Address: "192.168.1.20/24", Gateway: "192.168.1.1", Resolvers: []string{"192.168.1.1"}},
		Connectivity: netvmv1.Connectivity_CONNECTIVITY_FULL,
	}
}

func TestValidateVM(t *testing.T) {
	ok := func(s *netvmv1.Status) error {
		return ValidateVM(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: s}})
	}
	if err := ok(status()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*netvmv1.Status){
		"long name":            func(s *netvmv1.Status) { s.Wifi.Networks[0].Ssid = make([]byte, 33) },
		"hidden name":          func(s *netvmv1.Status) { s.Wifi.Networks[0].Ssid = nil },
		"same network":         func(s *netvmv1.Status) { s.Wifi.Networks[1].Ssid = s.Wifi.Networks[0].Ssid },
		"signal":               func(s *netvmv1.Status) { s.Wifi.Networks[0].Signal = 101 },
		"no security":          func(s *netvmv1.Status) { s.Wifi.Networks[0].Security = 0 },
		"WPA3 not personal":    func(s *netvmv1.Status) { s.Wifi.Networks[1].Wpa3 = true },
		"card":                 func(s *netvmv1.Status) { s.Ethernet[0].Mac = "eth0" },
		"active without state": func(s *netvmv1.Status) { s.Active.State = 0 },
		"active of both":       func(s *netvmv1.Status) { s.Active.Ethernet = "52:54:00:12:34:56" },
		"active of none":       func(s *netvmv1.Status) { s.Active.Connection = "" },
		"WPA3 not joined yet": func(s *netvmv1.Status) {
			s.Active.Wpa3, s.Active.State = true, netvmv1.ActiveState_ACTIVE_STATE_CONNECTING
		},
		"WPA3 by cable": func(s *netvmv1.Status) {
			s.Active = &netvmv1.Active{Ethernet: "52:54:00:12:34:56", State: netvmv1.ActiveState_ACTIVE_STATE_CONNECTED, Wpa3: true}
		},
		"active identifier":    func(s *netvmv1.Status) { s.Active.Connection = "Maison" },
		"refused identifier":   func(s *netvmv1.Status) { s.Refused = []string{"x"} },
		"IPv6 address":         func(s *netvmv1.Status) { s.Uplink.Address = "fd00::2/64" },
		"address without bits": func(s *netvmv1.Status) { s.Uplink.Address = "192.168.1.20" },
		"gateway":              func(s *netvmv1.Status) { s.Uplink.Gateway = "box" },
		"resolver with a port": func(s *netvmv1.Status) { s.Uplink.Resolvers = []string{"192.168.1.1:53"} },
		"too many resolvers": func(s *netvmv1.Status) {
			s.Uplink.Resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
		},
		"too many Ethernet": func(s *netvmv1.Status) { s.Ethernet = make([]*netvmv1.Ethernet, maxEthernet+1) },
	} {
		s := status()
		change(s)
		func() {
			defer func() {
				if recover() != nil {
					t.Errorf("%s: panic", name)
				}
			}()
			if err := ok(s); err == nil {
				t.Errorf("%s accepted", name)
			}
		}()
	}
	if err := ValidateVM(&netvmv1.VmMessage{}); err == nil {
		t.Error("empty message accepted")
	}
	if err := ValidateVM(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Hello{Hello: &netvmv1.Hello{Kernel: "7.0\x1b"}}}); err == nil {
		t.Error("control character in kernel accepted")
	}
}

func TestValidatePortal(t *testing.T) {
	for _, c := range []struct {
		address, answer string
		valid           bool
	}{
		{"http://detectportal.firefox.com/success.txt", "success", true},
		{"http://portal.exemple.fr:8080/test", "ok", true},
		{"", "", true},
		{"", "success", false},
		{"https://portal.exemple.fr/", "ok", false},
		{"http://user:secret@portal.exemple.fr/", "ok", false},
		{"http://portal.exemple.fr/", "", false},
		{"http://portal.exemple.fr/", "  ", false},
		{"http://portal.exemple.fr/\n", "ok", false},
		{"file:///etc/passwd", "ok", false},
	} {
		if err := ValidatePortal(c.address, c.answer); (err == nil) != c.valid {
			t.Errorf("%q %q: %v", c.address, c.answer, err)
		}
	}
}

// A box may take accents in its password: written in UTF-8, as
// NetworkManager accepts them.
func TestValidateConfigAccentedPassword(t *testing.T) {
	c := config()
	c.Connections[0].Password = "clé du réseau"
	if err := ValidateConfig(c); err != nil {
		t.Fatal(err)
	}
}
