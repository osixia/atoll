package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestNAT64Prefix(t *testing.T) {
	for _, c := range []struct {
		addr, prefix string
	}{
		{"64:ff9b::c000:aa", "64:ff9b::/96"},
		{"64:ff9b::c000:ab", "64:ff9b::/96"},
		{"2001:db8:64::c000:aa", "2001:db8:64::/96"},
		{"fd00:64::c000:ab", "fd00:64::/96"},
		// Not the address of ipv4only.arpa.
		{"64:ff9b::1.1.1.1", ""},
		// Special or of the VM: refused.
		{"fe80::c000:aa", ""},
		{"ff02::c000:aa", ""},
		{"::ffff:192.0.0.170", ""},
		{"::c000:aa", ""},
		{"fd61:746f:6c6c::c000:aa", ""},
	} {
		p, ok := nat64Prefix(netip.MustParseAddr(c.addr))
		if got := ""; ok {
			got = p.String()
			if got != c.prefix {
				t.Errorf("%s: %s, want %q", c.addr, got, c.prefix)
			}
		} else if c.prefix != "" {
			t.Errorf("%s: refused, want %s", c.addr, c.prefix)
		}
	}
}

func TestTaygaConfig(t *testing.T) {
	tr := translation{prefix: netip.MustParsePrefix("64:ff9b::/96"),
		resolvers: []netip.Addr{netip.MustParseAddr("2001:860:d002:1201::129:202"), netip.MustParseAddr("2001:860:d002:1201::129:201")}}
	conf := tr.config()
	for _, want := range []string{"tun-device at-clat\n", "ipv4-addr 192.0.0.2\n", "prefix 64:ff9b::/96\n", "map 192.0.0.1 fd61:746f:6c6c::1\n",
		"map 192.0.0.3 2001:860:d002:1201::129:202\n", "map 192.0.0.4 2001:860:d002:1201::129:201\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q:\n%s", want, conf)
		}
	}
	if got := tr.mapped(); len(got) != 2 || got[0] != "192.0.0.3" || got[1] != "192.0.0.4" {
		t.Errorf("mapped %v", got)
	}
}

// Without IPv6 resolvers, nothing is translated, nor started.
func TestTranslatorIdle(t *testing.T) {
	var x translator
	if x.follow(nat64Want{}) != nil || x.busy {
		t.Fatal("a translation without a network that asks for it")
	}
}
