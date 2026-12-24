package hostsettings

import (
	"context"
	"strings"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/settings"
)

// fakeCards records what the interface asks of the agent.
type fakeCards struct {
	logins        []*agentv1.WifiLogin
	forgot        []string
	radio         []bool
	scans         int
	leaves        int
	cards         map[string]bool
	wired         []*agentv1.WiredSettings
	wifiAddressed []string
	refusal       error
}

func (f *fakeCards) SetWiFiEnabled(_ context.Context, on bool) error {
	f.radio = append(f.radio, on)
	return f.refusal
}
func (f *fakeCards) ScanWiFi(context.Context) error { f.scans++; return f.refusal }
func (f *fakeCards) ConnectWiFi(_ context.Context, l *agentv1.WifiLogin) error {
	f.logins = append(f.logins, l)
	return f.refusal
}
func (f *fakeCards) DisconnectWiFi(context.Context) error { f.leaves++; return f.refusal }
func (f *fakeCards) ForgetWiFi(_ context.Context, id string) error {
	f.forgot = append(f.forgot, id)
	return f.refusal
}
func (f *fakeCards) ConfigureEthernet(_ context.Context, _ string, w *agentv1.WiredSettings) error {
	f.wired = append(f.wired, w)
	return f.refusal
}

func (f *fakeCards) ConfigureWiFi(_ context.Context, ssid []byte, w *agentv1.WiredSettings) error {
	f.wifiAddressed = append(f.wifiAddressed, string(ssid))
	f.wired = append(f.wired, w)
	return f.refusal
}

func (f *fakeCards) SetEthernetEnabled(_ context.Context, mac string, on bool) error {
	if f.cards == nil {
		f.cards = map[string]bool{}
	}
	f.cards[mac] = on
	return f.refusal
}

func cardsVM() *agentv1.NetworkVm {
	return &agentv1.NetworkVm{Connected: true, WifiPresent: true, WifiEnabled: true, WifiHardwareEnabled: true,
		Networks: []*agentv1.WifiNetwork{
			{Ssid: []byte("Gare"), Signal: 30, Security: agentv1.WifiSecurity_WIFI_SECURITY_OPEN, Weak: true, Forbidden: true},
			{Ssid: []byte("Maison"), Signal: 80, Security: agentv1.WifiSecurity_WIFI_SECURITY_PERSONAL, Saved: true, Active: true},
			{Ssid: []byte("Bureau"), Signal: 50, Security: agentv1.WifiSecurity_WIFI_SECURITY_ENTERPRISE, Saved: true, Refused: true},
		},
		Saved:        []*agentv1.SavedWifi{{Id: "a1b2c3d4e5f6", Ssid: []byte("Maison"), Secured: true}, {Id: "0a0b0c0d0e0f", Ssid: []byte("Bureau"), Secured: true}},
		Ethernet:     []*agentv1.EthernetCard{{Mac: "52:54:00:12:34:56", Carrier: true, Enabled: true}},
		Connectivity: agentv1.Connectivity_CONNECTIVITY_FULL}
}

func onCardsHost(vm *agentv1.NetworkVm, f *fakeCards) *Host {
	h := New()
	h.NetworkVM, h.Cards = func() *agentv1.NetworkVm { return vm }, f
	return h
}

func TestSnapshotOfTheNetworkVM(t *testing.T) {
	h := onCardsHost(cardsVM(), &fakeCards{})
	s := h.Snapshot()
	if s.NetworkError != "" || !s.WiFiRadio.Present || !s.WiFiRadio.CanDisable || s.WiFiRadio.CanEnable {
		t.Fatalf("radio: %+v, %q", s.WiFiRadio, s.NetworkError)
	}
	if len(s.Networks) != 3 || s.Networks[0].Name != "Maison" || !s.Networks[0].Active || s.Networks[0].Security != "WPA2" {
		t.Fatalf("networks: %+v", s.Networks)
	}
	byName := map[string]settings.Network{}
	for _, n := range s.Networks {
		byName[n.Name] = n
	}
	if !byName["Bureau"].Refused || byName["Bureau"].Security != settings.SecurityEnterprise || byName["Gare"].Security != "" || byName["Gare"].Saved ||
		!byName["Gare"].Weak || !byName["Gare"].Forbidden || byName["Maison"].Weak {
		t.Fatalf("networks: %+v", byName)
	}
	if len(s.SavedNetworks) != 2 || s.SavedNetworks[0].Name != "Bureau" || s.SavedNetworks[0].ID != networkID([]byte("Bureau")) {
		t.Fatalf("saved: %+v", s.SavedNetworks)
	}
	if len(s.Ethernet) != 1 || s.Ethernet[0].Name != "52:54:00:12:34:56" || s.Ethernet[0].Status != "Déconnecté" {
		t.Fatalf("Ethernet: %+v", s.Ethernet)
	}
	if h.Snapshot().LinkLevel != settings.NetworkConnected {
		t.Fatal("not connected")
	}
	// The VM that starts again shows it, and a portal asks for a sign-in.
	vm := cardsVM()
	vm.Connected, vm.Connectivity = false, agentv1.Connectivity_CONNECTIVITY_PORTAL
	h = onCardsHost(vm, &fakeCards{})
	if s := h.Snapshot(); s.NetworkError == "" || !s.Portal.Detected || s.Portal.Network != "Maison" {
		t.Fatalf("restart and portal: %q %+v", s.NetworkError, s.Portal)
	}
	if h.Snapshot().LinkLevel != settings.NetworkActionRequired {
		t.Fatal("portal not reported")
	}
}

func TestChangesGoToTheAgent(t *testing.T) {
	f := &fakeCards{}
	h := onCardsHost(cardsVM(), f)
	if err := h.ConnectWiFi(networkID([]byte("Gare")), ""); err != nil {
		t.Fatal(err)
	}
	if err := h.ConnectWiFi(networkID([]byte("Maison")), "correct horse"); err != nil {
		t.Fatal(err)
	}
	if err := h.ConnectEnterpriseWiFi(networkID([]byte("Bureau")), settings.EnterpriseLogin{Method: settings.MethodTTLS, Identity: " camille ", Password: "secret", Domain: "radius.exemple.fr"}); err != nil {
		t.Fatal(err)
	}
	if err := h.ConnectEnterpriseWiFi(networkID([]byte("Bureau")), settings.EnterpriseLogin{Method: settings.MethodTTLS, Identity: "camille", Password: "secret", Domain: "radius"}); err == nil {
		t.Fatal("a sign-in without a valid domain was sent")
	}
	if len(f.logins) != 3 || string(f.logins[0].Ssid) != "Gare" || f.logins[1].Password != "correct horse" ||
		f.logins[2].Enterprise.Method != agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS || f.logins[2].Enterprise.Identity != "camille" {
		t.Fatalf("logins: %v", f.logins)
	}
	if err := h.ForgetWiFi(networkID([]byte("Maison"))); err != nil || len(f.forgot) != 1 || f.forgot[0] != "a1b2c3d4e5f6" {
		t.Fatalf("forget: %v %v", err, f.forgot)
	}
	if err := h.ForgetWiFi(networkID([]byte("Gare"))); err == nil {
		t.Fatal("a network not saved forgotten")
	}
	if err := h.ConnectWiFi("zz", ""); err == nil {
		t.Fatal("an invalid identifier sent")
	}
	_ = h.SetWiFiEnabled(false)
	_ = h.RefreshWiFi()
	_ = h.DisconnectWiFi()
	_ = h.SetAllEthernetEnabled(false)
	if len(f.radio) != 1 || f.radio[0] || f.scans != 1 || f.leaves != 1 || f.cards["52:54:00:12:34:56"] {
		t.Fatalf("changes: %+v", f)
	}
}

// Without the network VM, the interface keeps NetworkManager of the host.
func TestWithoutTheNetworkVM(t *testing.T) {
	f := &fakeCards{}
	h := onCardsHost(nil, f)
	h.NetworkVM = func() *agentv1.NetworkVm { return nil }
	if err := h.SetWiFiEnabled(true); err == nil || len(f.radio) != 0 {
		t.Fatalf("change sent to the agent: %v %+v", err, f)
	}
}

func TestRelayedEthernet(t *testing.T) {
	n := fromCards(&agentv1.NetworkVm{Connected: true, Ethernet: []*agentv1.EthernetCard{
		{Mac: "00:00:5e:00:53:01", Carrier: true, Enabled: true, Connected: true, Relayed: true},
		{Mac: "00:00:5e:00:53:02", Carrier: true, Relayed: true, Forbidden: true},
	}})
	if e := n.Ethernet[0]; !e.Relayed || e.Forbidden || !e.CanToggle || e.Status != "Connecté" {
		t.Errorf("relayed card: %+v", e)
	}
	if e := n.Ethernet[1]; !e.Forbidden || e.CanToggle || e.Status != "Non autorisée sur cet ordinateur" {
		t.Errorf("forbidden card: %+v", e)
	}
}

func TestWiredSettings(t *testing.T) {
	vm := cardsVM()
	vm.Ethernet[0].NoAddress, vm.Ethernet[0].AsksLogin = true, true
	f := &fakeCards{}
	h := onCardsHost(vm, f)
	e := h.Snapshot().Ethernet[0]
	if !e.CanConfigure || !e.NoAddress || !e.AsksLogin || e.Status != "Branchée, mais ce réseau ne donne pas d’adresse automatiquement" {
		t.Fatalf("waiting for an address: %+v", e)
	}
	if err := h.SetEthernetAddress(e.Name, &settings.EthernetAddress{Address: "192.168.1.20", Mask: "/24"}); err != nil {
		t.Fatal(err)
	}
	if err := h.SetEthernetAddress(e.Name, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.SetEthernetLogin(e.Name, &settings.EnterpriseLogin{Method: settings.MethodPEAP, Identity: "marie", Password: "secret", Domain: "radius.exemple.fr"}); err != nil {
		t.Fatal(err)
	}
	if err := h.SetEthernetLogin(e.Name, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.wired) != 4 || f.wired[0].Address.GetAddress() != "192.168.1.20" || f.wired[0].Automatic || !f.wired[1].Automatic ||
		f.wired[2].Enterprise.GetMethod() != agentv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP || !f.wired[3].ForgetLogin {
		t.Fatalf("asked: %v", f.wired)
	}
	vm.Ethernet[0] = &agentv1.EthernetCard{Mac: e.Name, Carrier: true, Enabled: true, Connected: true, Address: &agentv1.WiredAddress{Address: "192.168.1.20", Mask: "24"}}
	if e := h.Snapshot().Ethernet[0]; e.Status != "Connecté · adresse fixe 192.168.1.20" || e.Address == nil || e.Address.Mask != "24" {
		t.Fatalf("fixed address: %+v", e)
	}
	vm.Ethernet[0].Unreachable = true
	if e := h.Snapshot().Ethernet[0]; e.Status != "Adresse fixe : pas d’accès à Internet par ce réseau" {
		t.Fatalf("unreachable: %+v", e)
	}
}

// A Wi-Fi network without address says so, and takes a fixed one through
// the agent, by its name.
func TestWiFiAddress(t *testing.T) {
	vm := cardsVM()
	vm.Networks[1].Active, vm.Networks[1].NoAddress = false, true
	f := &fakeCards{}
	h := onCardsHost(vm, f)
	var maison settings.Network
	for _, n := range h.Snapshot().Networks {
		if n.Name == "Maison" {
			maison = n
		}
	}
	if !maison.NoAddress || maison.Address != nil {
		t.Fatalf("without address: %+v", maison)
	}
	if err := h.SetWiFiAddress(maison.ID, &settings.EthernetAddress{Address: "192.168.1.20", Mask: "/24"}); err != nil {
		t.Fatal(err)
	}
	if err := h.SetWiFiAddress(maison.ID, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.wifiAddressed) != 2 || f.wifiAddressed[0] != "Maison" || f.wired[0].Address.GetAddress() != "192.168.1.20" || !f.wired[1].Automatic {
		t.Fatalf("asked: %v %v", f.wifiAddressed, f.wired)
	}
	vm.Networks[1].Address = &agentv1.WiredAddress{Address: "192.168.1.20", Mask: "24"}
	for _, n := range h.Snapshot().Networks {
		if n.Name == "Maison" && (n.Address == nil || n.Address.Address != "192.168.1.20") {
			t.Fatalf("fixed: %+v", n)
		}
	}
}

func TestIPv6OnlyConnectedWithoutInternet(t *testing.T) {
	vm := cardsVM()
	vm.Connectivity = agentv1.Connectivity_CONNECTIVITY_IPV6_ONLY
	h := onCardsHost(vm, &fakeCards{})
	if s := h.Snapshot(); s.Internet != "ipv6Only" || s.Portal.Detected || s.LinkLevel != settings.NetworkConnected {
		t.Fatalf("Internet=%q, portal=%v, link=%v", s.Internet, s.Portal.Detected, s.LinkLevel)
	}
	vm.Connectivity = agentv1.Connectivity_CONNECTIVITY_FULL
	if s := h.Snapshot(); s.Internet != "full" {
		t.Fatalf("Internet after recovery: %q", s.Internet)
	}
}

// A port or a network joined by the certificate of the computer asks the
// person nothing, and says it is the computer the network refused.
func TestJoinedByTheCertificate(t *testing.T) {
	e := &agentv1.EthernetCard{Mac: "AA:BB:CC:DD:EE:01", Carrier: true, Enabled: true, Certificate: true}
	n := fromCards(&agentv1.NetworkVm{WifiPresent: true, Networks: []*agentv1.WifiNetwork{{Ssid: []byte("Bureau"), Certificate: true}}, Ethernet: []*agentv1.EthernetCard{e}})
	if !n.Networks[0].Certificate || !n.Ethernet[0].Certificate || n.Ethernet[0].Status != "Connexion…" {
		t.Fatalf("%+v %+v", n.Networks, n.Ethernet)
	}
	for _, set := range []func(){func() { e.NoAddress = true }, func() { e.Refused = true }} {
		set()
		if s := wiredStatus(e); !strings.Contains(s, "cet ordinateur") || !strings.Contains(s, "administrateur") {
			t.Fatalf("status %q", s)
		}
	}
}
