package main

import (
	"net/netip"
	"testing"
)

func TestNAT64DNSLayouts(t *testing.T) {
	for _, tc := range []struct{ answer, want string }{
		{"2001:db8:c000:aa::", "2001:db8::/32"},
		{"2001:db8:12c0:0:ab::", "2001:db8:1200::/40"},
		{"2001:db8:1234:c000:0:aa00::", "2001:db8:1234::/48"},
		{"2001:db8:1234:56c0:0:ab::", "2001:db8:1234:5600::/56"},
		{"2001:db8:1234:5678:c0:0:aa00:0", "2001:db8:1234:5678::/64"},
		{"2001:db8:1234:5678:ab:cdef:c000:ab", "2001:db8:1234:5678:ab:cdef::/96"},
	} {
		got, ok := nat64Prefix(netip.MustParseAddr(tc.answer))
		if !ok || got != netip.MustParsePrefix(tc.want) {
			t.Errorf("%s: got %s, want %s", tc.answer, got, tc.want)
		}
	}
	for _, bad := range []string{
		"2001:db8:c000:aa:100::", // reserved octet
		"2001:db8:c000:aa::1",    // noncanonical suffix
		"2001:db8:12c0:0:ac::",   // wrong marker
		"2001:db8:c000:aa::%x",   // scoped answer
		"fd61:746f:c000:aa::",    // contains the VM prefix
	} {
		if p, ok := nat64Prefix(netip.MustParseAddr(bad)); ok {
			t.Errorf("accepted %s as %s", bad, p)
		}
	}
}

func TestInvalidNAT64Prefixes(t *testing.T) {
	for _, bad := range []string{
		"192.0.2.1/32", "::/32", "fe80::/40", "ff00::/56", "::ffff:0:0/96",
		"2001:db8::/72", "2001:db8::1/64", "2001:db8:1234:5678:100::/96",
		"fd61:746f::/32", "fd61:746f:6c6c::/64",
	} {
		if validNAT64Prefix(netip.MustParsePrefix(bad)) {
			t.Errorf("accepted %s", bad)
		}
	}
}
