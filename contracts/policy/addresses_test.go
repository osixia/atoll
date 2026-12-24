package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestFixedAddresses(t *testing.T) {
	read := func(entries string) error {
		_, err := ParseComputer([]byte(`{"fixedAddresses":{"value":[` + entries + `]}}`))
		return err
	}
	const card, rest = `{"card":"00:00:5e:00:53:10",`, `"address":"192.168.1.20","mask":24`
	for name, entries := range map[string]string{
		"none":          ``,
		"a card":        card + rest + `}`,
		"any card":      `{"anyCard":true,` + rest + `}`,
		"a Wi-Fi":       `{"wifi":"Maison",` + rest + `,"gateway":"192.168.1.1","dns":["192.168.1.1","9.9.9.9"]}`,
		"each once":     card + rest + `},{"anyCard":true,"address":"10.0.0.2","mask":8},{"wifi":"Maison","address":"10.0.0.5","mask":30}`,
		"first address": card + `"address":"192.168.1.1","mask":24}`,
	} {
		if err := read(entries); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, test := range map[string]struct {
		entries string
		want    error
	}{
		"no target":            {`{` + rest + `}`, errAddressTarget},
		"two targets":          {`{"card":"00:00:5e:00:53:10","anyCard":true,` + rest + `}`, errAddressTarget},
		"card in capitals":     {`{"card":"00:00:5E:00:53:10",` + rest + `}`, errAddressCard},
		"card of a group":      {`{"card":"01:00:5e:00:53:10",` + rest + `}`, errAddressCard},
		"card of zeros":        {`{"card":"00:00:00:00:00:00",` + rest + `}`, errAddressCard},
		"Wi-Fi name":           {`{"wifi":"` + strings.Repeat("a", 33) + `",` + rest + `}`, errSSID},
		"address":              {card + `"address":"192.168.1.300","mask":24}`, errAddress},
		"address with mask":    {card + `"address":"192.168.1.20/24","mask":24}`, errAddress},
		"IPv6":                 {card + `"address":"fd00::1","mask":24}`, errAddress},
		"loopback":             {card + `"address":"127.0.0.2","mask":24}`, errAddress},
		"no address":           {card + `"mask":24}`, errAddress},
		"network itself":       {card + `"address":"192.168.1.0","mask":24}`, errAddressNetwork},
		"broadcast":            {card + `"address":"192.168.1.255","mask":24}`, errAddressNetwork},
		"no mask":              {card + `"address":"192.168.1.20"}`, errAddressMask},
		"mask":                 {card + `"address":"192.168.1.20","mask":31}`, errAddressMask},
		"negative mask":        {card + `"address":"192.168.1.20","mask":-1}`, errAddressMask},
		"gateway elsewhere":    {card + rest + `,"gateway":"192.168.2.1"}`, errAddressGateway},
		"gateway is itself":    {card + rest + `,"gateway":"192.168.1.20"}`, errAddressGateway},
		"gateway is no number": {card + rest + `,"gateway":"box"}`, errAddressGateway},
		"DNS":                  {card + rest + `,"dns":["127.0.0.1"]}`, errAddressDNS},
		"DNS twice":            {card + rest + `,"dns":["9.9.9.9","9.9.9.9"]}`, errAddressDNS},
		"four DNS":             {card + rest + `,"dns":["9.9.9.1","9.9.9.2","9.9.9.3","9.9.9.4"]}`, errAddressDNS},
	} {
		if err := read(test.entries); !errors.Is(err, test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	var many []string
	for i := range MaxFixedAddresses + 1 {
		many = append(many, fmt.Sprintf(`{"wifi":"Maison %d",%s}`, i, rest))
	}
	for name, entries := range map[string]string{
		"twice the card":  card + rest + `},` + card + rest + `}`,
		"twice any":       `{"anyCard":true,` + rest + `},{"anyCard":true,` + rest + `}`,
		"unknown part":    card + rest + `,"vlan":3}`,
		"too many":        strings.Join(many, ","),
		"mask in letters": card + `"address":"192.168.1.20","mask":"24"}`,
	} {
		if read(entries) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, raw := range []string{`{"fixedAddresses":{"value":[]}}`, `{"localAddresses":{"value":false}}`} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s in the policy of a person", raw)
		}
		if _, err := ParseOrganization([]byte(raw)); err == nil {
			t.Errorf("%s in the organisation", raw)
		}
	}
}

func TestFixedAddressCompleted(t *testing.T) {
	address, gateway, dns := FixedAddress{Address: "192.168.1.20", Mask: 24}.Static()
	if address != "192.168.1.20/24" || gateway != "192.168.1.1" || !slices.Equal(dns, []string{"192.168.1.1"}) {
		t.Fatal(address, gateway, dns)
	}
	// Itself the first address: no gateway to guess.
	if gateway, dns := CompleteStatic(netip.MustParsePrefix("192.168.1.1/24"), "", nil); gateway != "" || len(dns) != 0 {
		t.Fatal(gateway, dns)
	}
}

// The MDM alone gives the fixed addresses: a local document neither gives
// nor keeps any, an import neither gives nor lifts them; the entry of one is
// a setting of the administrator too.
func TestFixedAddressesByMDMAlone(t *testing.T) {
	list := &Setting[[]FixedAddress]{Value: []FixedAddress{{AnyCard: true, Address: "192.168.1.20", Mask: 24}}}
	local := Computer{FixedAddresses: list}
	for _, m := range []*MDMLayer[Computer]{nil, {}} {
		if ResolveComputer(local, m).FixedAddresses != nil {
			t.Fatal("given by the local file")
		}
		if _, err := LocalizeComputer(Computer{}, local, m, Administer); err != ErrAddressesOnlyByMDM {
			t.Fatalf("written by the administrator: %v", err)
		}
		if next, err := LocalizeComputer(Computer{}, local, m, Import); err != nil || next.FixedAddresses != nil {
			t.Fatalf("imported: %v %v", next.FixedAddresses, err)
		}
	}
	layer := func(lock Lock) *MDMLayer[Computer] {
		m := &MDMLayer[Computer]{Document: local, Locks: map[string]Lock{}}
		if lock != "" {
			m.Locks[FixedAddressesLock] = lock
		}
		return m
	}
	for _, lock := range []Lock{"", LockPerson, LockAll} {
		m := layer(lock)
		now := ResolveComputer(Computer{}, m)
		if now.FixedAddresses == nil || now.FixedAddresses.Imposed != (lock != "") {
			t.Fatalf("lock %q: %+v", lock, now.FixedAddresses)
		}
		// Another setting changed, the addresses as read.
		asked := now
		asked.LocalAddresses = &Setting[bool]{}
		next, err := LocalizeComputer(Computer{}, asked, m, Administer)
		if err != nil || next.FixedAddresses != nil || next.LocalAddressesAllowed() {
			t.Fatalf("lock %q, written back: %+v %v", lock, next, err)
		}
		// An import without any does not lift them.
		if next, err = LocalizeComputer(Computer{}, Computer{}, m, Import); err != nil || ResolveComputer(next, m).FixedAddresses == nil {
			t.Fatalf("lock %q, lifted by an import: %v", lock, err)
		}
		// Others in their place.
		other := now
		other.FixedAddresses = &Setting[[]FixedAddress]{Value: []FixedAddress{{AnyCard: true, Address: "192.168.1.21", Mask: 24}}}
		if _, err := LocalizeComputer(Computer{}, other, m, Administer); err == nil {
			t.Fatalf("lock %q: replaced on the spot", lock)
		}
	}
	// Dropped by the administrator, when the MDM leaves it to them.
	dropped := ResolveComputer(Computer{}, layer(LockPerson))
	dropped.FixedAddresses = nil
	next, err := LocalizeComputer(Computer{}, dropped, layer(LockPerson), Administer)
	if err != nil || ResolveComputer(next, layer(LockPerson)).FixedAddresses != nil {
		t.Fatalf("not dropped: %v", err)
	}
	if _, err := LocalizeComputer(Computer{}, Computer{}, layer(LockAll), Administer); !errors.Is(err, ErrLockedByOrganization) {
		t.Fatalf("dropped although locked for everyone: %v", err)
	}
}
