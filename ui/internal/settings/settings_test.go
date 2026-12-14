package settings

import (
	"slices"
	"testing"
)

func TestEnterpriseLogin(t *testing.T) {
	ok := EnterpriseLogin{Method: MethodTTLS, Identity: "marie", Password: "secret", Domain: "radius.osixia-atoll.fr"}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []EnterpriseLogin{
		{Method: "md5", Identity: "marie", Password: "secret", Domain: "osixia-atoll.fr"},
		{Method: MethodPEAP, Identity: " ", Password: "secret", Domain: "osixia-atoll.fr"},
		{Method: MethodPEAP, Identity: "marie", Domain: "osixia-atoll.fr"},
		{Method: MethodPEAP, Identity: "marie", Password: "secret", Domain: "localhost"},
		{Method: MethodPEAP, Identity: "marie", Password: "secret", Domain: "osixia-atoll.fr;evil"},
		{Method: MethodPEAP, Identity: "marie", Password: "secret", Domain: "-a.fr"},
	} {
		if bad.Check() == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestSortNetworks(t *testing.T) {
	list := []Network{
		{ID: "1", Name: "Étoile", Bars: 3}, {ID: "2", Name: "etoile64", Bars: 3}, {ID: "3", Name: "Zèbre", Bars: 3},
		{ID: "4", Name: "eté", Bars: 3}, {ID: "5", Name: "S24", Bars: 1, Active: true}, {ID: "6", Name: "Abri", Bars: 2},
	}
	SortNetworks(list)
	var got []string
	for _, n := range list {
		got = append(got, n.Name)
	}
	want := []string{"S24", "eté", "Étoile", "etoile64", "Zèbre", "Abri"}
	if !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

func TestDestination(t *testing.T) {
	both := []string{"Debian", "Ubuntu"}
	for _, c := range []struct {
		name             string
		allowed, running []string
		last, want       string
	}{
		{"one running, never used", both, []string{"Debian"}, "", "Debian"},
		{"one running, used elsewhere", both, []string{"Debian"}, "Ubuntu", "Debian"},
		{"one running, not allowed there", []string{"Ubuntu"}, []string{"Debian"}, "", ""},
		{"two running, last one runs", both, both, "Ubuntu", "Ubuntu"},
		{"two running, never used", both, both, "", ""},
		{"two running, last one stopped", both, []string{"Debian", "Kali"}, "Ubuntu", ""},
		{"two running, last one no longer allowed", []string{"Debian"}, both, "Ubuntu", ""},
		{"none running", both, nil, "Debian", ""},
	} {
		if got := Destination(c.allowed, c.running, c.last); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRules(t *testing.T) {
	stick := Device{Bus: BusUSB, Kind: KindStorage, Identity: "usb:0781:5583:4C530001"}
	other := Device{Bus: BusUSB, Kind: KindStorage, Identity: "usb:0781:5583:99"}
	headset := Device{Bus: BusBluetooth, Kind: KindAudio, Identity: "bluetooth:AC:80"}
	for _, tc := range []struct {
		name  string
		rules Rules
		d     Device
		want  string
	}{
		{"no rule", Rules{}, stick, ""},
		{"kind off", Rules{Off: []string{KindKey(BusUSB, KindStorage)}}, stick, "type désactivé"},
		{"kind off on the other bus", Rules{Off: []string{KindKey(BusBluetooth, KindAudio)}}, stick, ""},
		{"black list", Rules{Deny: []DeviceRef{{Bus: BusUSB, Identity: stick.Identity}}}, stick, NotOffered},
		{"white list", Rules{Allow: []DeviceRef{{Bus: BusUSB, Identity: stick.Identity}}}, stick, ""},
		{"out of the white list", Rules{Allow: []DeviceRef{{Bus: BusUSB, Identity: stick.Identity}}}, other, "hors de la liste blanche"},
		{"white list of the other bus", Rules{Allow: []DeviceRef{{Bus: BusUSB, Identity: stick.Identity}}}, headset, ""},
		{"model in the white list", Rules{Allow: []DeviceRef{{Bus: BusUSB, Identity: "usb:0781:5583:"}}}, other, ""},
		{"black list wins", Rules{Allow: []DeviceRef{{Bus: BusUSB, Identity: "usb:0781:5583:"}}, Deny: []DeviceRef{{Bus: BusUSB, Identity: other.Identity}}}, other, NotOffered},
	} {
		if got := tc.rules.Reason(tc.d.Kind, tc.d.Bus, tc.d.Identity); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestGlobalRestrictionAlsoBlocksCameras(t *testing.T) {
	called := false
	h := Hardening{Disabled: func(d Device) string {
		if d.Kind == KindCamera {
			return "caméra désactivée"
		}
		return ""
	}, Station: func(Device) string { called = true; return "" }}
	if h.Refusal(Device{Kind: KindCamera, Bus: BusUSB}) != "caméra désactivée" || called {
		t.Fatal("global restriction ignored for camera")
	}
	if h.Refusal(Device{Kind: KindStorage, Bus: BusUSB}) != "" || !called {
		t.Fatal("ordinary rules stopped working")
	}
}
