package netvm

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

const (
	cardA = "00:00:5e:00:53:10"
	cardB = "00:00:5e:00:53:11"
)

// addressed are the rules giving list, the Wi-Fi Maison being one of the
// organisation.
func addressed(imposed bool, list ...OrgAddress) Rules {
	r := Rules{OrgWiFis: orgRules.OrgWiFis[:1], Addresses: list}
	for i := range r.Addresses {
		r.Addresses[i].Gateway, r.Addresses[i].Resolvers, r.Addresses[i].Imposed = "192.168.1.1", []string{"192.168.1.1"}, imposed
	}
	return r
}

func withCards(t *testing.T, r Rules, cards ...string) *Manager {
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb"), Rules: r}, cards: cards, status: &netvmv1.Status{}}
	for _, mac := range cards {
		m.status.Ethernet = append(m.status.Ethernet, &netvmv1.Ethernet{Mac: mac, Carrier: true, Enabled: true})
	}
	return m
}

func wiredGiven(t *testing.T, m *Manager) map[string]string {
	t.Helper()
	m.mu.Lock()
	m.load()
	c := m.config
	m.mu.Unlock()
	given := m.sent(c)
	if err := validateWired(given.Wired, true); err != nil {
		t.Fatal(err)
	}
	list := map[string]string{}
	for _, w := range given.Wired {
		list[w.Mac] = w.Address.GetAddress()
	}
	return list
}

func fixed(address string) *agentv1.WiredSettings {
	return &agentv1.WiredSettings{Address: &agentv1.WiredAddress{Address: address, Mask: "24"}}
}

// The address of a card goes before the one for any card; the one of a card
// not there is given for when it comes; the one of a Wi-Fi that is not the
// organisation's, to none.
func TestAddressesGiven(t *testing.T) {
	const absent = "00:00:5e:00:53:12"
	r := addressed(true, OrgAddress{AnyCard: true, Address: "192.168.1.20/24"}, OrgAddress{Card: cardB, Address: "192.168.1.21/24"},
		OrgAddress{Card: absent, Address: "192.168.1.22/24"}, OrgAddress{SSID: "Maison", Address: "192.168.1.23/24"}, OrgAddress{SSID: "Ailleurs", Address: "192.168.1.24/24"})
	m := withCards(t, r, cardA, cardB)
	got := wiredGiven(t, m)
	if len(got) != 3 || got[cardA] != "192.168.1.20/24" || got[cardB] != "192.168.1.21/24" || got[absent] != "192.168.1.22/24" {
		t.Fatalf("cards: %v", got)
	}
	c := &netvmv1.Config{Connections: []*netvmv1.Connection{
		{Id: "aaaaaaaaaaaa", Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "mot de passe"},
		{Id: "bbbbbbbbbbbb", Ssid: []byte("Ailleurs"), Security: netvmv1.Security_SECURITY_OPEN}}}
	given := m.given(c)
	if byName(given, "Maison").Address.GetAddress() != "192.168.1.23/24" || byName(given, "Ailleurs").Address != nil {
		t.Fatalf("Wi-Fi: %v", given.Connections)
	}
	if byName(c, "Maison").Address != nil {
		t.Fatal("written among the settings of the person")
	}
}

// Past the cards the VM takes, those there go first.
func TestAddressesBounded(t *testing.T) {
	var list []OrgAddress
	for i := range maxEthernet {
		list = append(list, OrgAddress{Card: "00:00:5e:00:54:0" + string(rune('0'+i)), Address: "192.168.1.30/24"})
	}
	list = append(list, OrgAddress{AnyCard: true, Address: "192.168.1.20/24"})
	got := wiredGiven(t, withCards(t, addressed(true, list...), cardA))
	if len(got) != maxEthernet || got[cardA] != "192.168.1.20/24" {
		t.Fatalf("%v", got)
	}
}

// Imposed, the address holds over the person's, who changes nothing, but
// theirs comes back with the setting gone.
func TestAddressImposed(t *testing.T) {
	m := withCards(t, Rules{}, cardA)
	if err := m.ConfigureEthernet(cardA, fixed("192.168.1.50")); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRules(t.Context(), addressed(true, OrgAddress{Card: cardA, Address: "192.168.1.20/24"})); err != nil {
		t.Fatal(err)
	}
	if got := wiredGiven(t, m); got[cardA] != "192.168.1.20/24" {
		t.Fatalf("given: %v", got)
	}
	for _, w := range []*agentv1.WiredSettings{fixed("192.168.1.51"), {Automatic: true}} {
		if err := m.ConfigureEthernet(cardA, w); err != ErrAddressImposed {
			t.Fatalf("changed: %v", err)
		}
	}
	if e := m.Snapshot().Ethernet[0]; e.Address.GetAddress() != "192.168.1.20" || !e.AddressGiven || !e.AddressClosed {
		t.Fatalf("shown: %v", e)
	}
	// The account of the port stays the person's.
	login := &agentv1.EnterpriseLogin{Method: agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Identity: "lucie", Password: "secret", Domain: "radius.example.org"}
	if err := m.ConfigureEthernet(cardA, &agentv1.WiredSettings{Enterprise: login}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRules(t.Context(), Rules{}); err != nil {
		t.Fatal(err)
	}
	if got := wiredGiven(t, m); got[cardA] != "192.168.1.50/24" {
		t.Fatalf("after: %v", got)
	}
}

// Only proposed, the address gives way to the person's, and to the automatic
// they choose, which holds until the MDM gives none; then nothing is left.
func TestAddressProposed(t *testing.T) {
	r := addressed(false, OrgAddress{Card: cardA, Address: "192.168.1.20/24"})
	m := withCards(t, r, cardA)
	want := func(address string) {
		t.Helper()
		if got := wiredGiven(t, m); got[cardA] != address {
			t.Fatalf("%v, want %q", got, address)
		}
	}
	want("192.168.1.20/24")
	if err := m.ConfigureEthernet(cardA, &agentv1.WiredSettings{Automatic: true}); err != nil {
		t.Fatal(err)
	}
	want("")
	if e := m.Snapshot().Ethernet[0]; e.Address != nil || e.AddressGiven || e.AddressClosed {
		t.Fatalf("shown: %v", e)
	}
	if stored, err := readAll(m.Config.Store); err != nil || len(stored.Wired) != 1 || !stored.Wired[0].Automatic {
		t.Fatalf("choice not kept: %v %v", stored, err)
	}
	if err := m.ConfigureEthernet(cardA, fixed("192.168.1.50")); err != nil {
		t.Fatal(err)
	}
	want("192.168.1.50/24")
	if err := m.SetRules(t.Context(), Rules{}); err != nil {
		t.Fatal(err)
	}
	if err := m.ConfigureEthernet(cardA, &agentv1.WiredSettings{Automatic: true}); err != nil {
		t.Fatal(err)
	}
	if m.wired(cardA) != nil {
		t.Fatal("left without any setting")
	}
}

// Entry forbidden: the address the person had no longer serves, one given
// still does, and the refusal says who forbids it.
func TestNoOwnAddress(t *testing.T) {
	m := withCards(t, Rules{}, cardA, cardB)
	for _, mac := range []string{cardA, cardB} {
		if err := m.ConfigureEthernet(mac, fixed("192.168.1.50")); err != nil {
			t.Fatal(err)
		}
	}
	r := addressed(false, OrgAddress{Card: cardB, Address: "192.168.1.20/24"})
	r.NoOwnAddress, r.NoOwnAddressBy = true, policy.SetByOrganization
	if err := m.SetRules(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	if got := wiredGiven(t, m); len(got) != 1 || got[cardB] != "192.168.1.20/24" {
		t.Fatalf("given: %v", got)
	}
	for _, mac := range []string{cardA, cardB} {
		err := m.ConfigureEthernet(mac, fixed("192.168.1.51"))
		if !errors.Is(err, ErrNoOwnAddress) || !strings.Contains(err.Error(), policy.SetByOrganization) {
			t.Fatalf("%s: %v", mac, err)
		}
	}
}

// A card plugged in after the configuration was given gets its address then,
// once; an address changed while on a Wi-Fi reaches the VM.
func TestAddressWhileConnected(t *testing.T) {
	r := addressed(true, OrgAddress{AnyCard: true, Address: "192.168.1.20/24"}, OrgAddress{SSID: "Maison", Address: "192.168.1.23/24"})
	m, vm, ctx := joined(t, func(m *Manager) { m.Config.Rules = r })
	status := inRange(1)
	status.GetStatus().Ethernet = []*netvmv1.Ethernet{{Mac: cardA, Carrier: true, Enabled: true}}
	vm.send(status)
	c := <-vm.configs
	if len(c.Wired) != 1 || c.Wired[0].Mac != cardA || c.Wired[0].Address.GetAddress() != "192.168.1.20/24" {
		t.Fatalf("plugged in: %v", c.Wired)
	}
	status.GetStatus().Generation = c.Generation
	vm.send(status)
	changed := addressed(true, OrgAddress{AnyCard: true, Address: "192.168.1.21/24"}, OrgAddress{SSID: "Maison", Address: "192.168.1.24/24"})
	if err := m.SetRules(ctx, changed); err != nil {
		t.Fatal(err)
	}
	next := <-vm.configs
	if next.Generation != c.Generation+1 {
		t.Fatalf("given again for a card already told: %d after %d", next.Generation, c.Generation)
	}
	if next.Wired[0].Address.GetAddress() != "192.168.1.21/24" || byName(next, "Maison").Address.GetAddress() != "192.168.1.24/24" {
		t.Fatalf("changed: %v", next)
	}
	if err := m.SetRules(ctx, Rules{OrgWiFis: r.OrgWiFis}); err != nil {
		t.Fatal(err)
	}
	if last := <-vm.configs; len(last.Wired) != 0 || byName(last, "Maison").Address != nil {
		t.Fatalf("taken back: %v", last)
	}
	if err := m.ConfigureWiFi(ctx, []byte("Maison"), fixed("192.168.1.50")); err != nil {
		t.Fatalf("own address refused: %v", err)
	}
}

// The mark of the person's choice never goes to the VM.
func TestAutomaticNotSent(t *testing.T) {
	w := []*netvmv1.Wired{{Mac: cardA, Automatic: true}}
	if validateWired(w, false) != nil || validateWired(w, true) == nil {
		t.Fatal("mark of the agent")
	}
}

// The person's own addresses go with a lock for everyone, where one is given
// or everywhere, the rest of the ports staying.
func TestClearAddresses(t *testing.T) {
	kept := func() (dirFiles, *Manager) {
		m := withCards(t, Rules{}, cardA, cardB)
		files := dirFiles{t.TempDir()}
		if err := m.Reload(files); err != nil {
			t.Fatal(err)
		}
		for _, mac := range []string{cardA, cardB} {
			if err := m.ConfigureEthernet(mac, fixed("192.168.1.50")); err != nil {
				t.Fatal(err)
			}
		}
		return files, m
	}
	files, _ := kept()
	given := []policy.FixedAddress{{Card: cardA, Address: "192.168.1.20", Mask: 24}}
	if cleared, err := ClearAddresses(files, false, given); err != nil || !cleared {
		t.Fatal(cleared, err)
	}
	if c := readPersonal(files); len(c.Wired) != 1 || c.Wired[0].Mac != cardB {
		t.Fatalf("one given: %v", c.Wired)
	}
	if cleared, err := ClearAddresses(files, false, given); err != nil || cleared {
		t.Fatal("cleared twice", err)
	}
	if cleared, err := ClearAddresses(files, true, nil); err != nil || !cleared {
		t.Fatal(cleared, err)
	}
	if c := readPersonal(files); len(c.Wired) != 0 {
		t.Fatalf("every one: %v", c.Wired)
	}
	empty := dirFiles{t.TempDir()}
	if cleared, err := ClearAddresses(empty, true, nil); err != nil || cleared || readPersonal(empty) != nil {
		t.Fatal("written in a space without any", err)
	}
}
